#!/usr/bin/env python3
# Author: Mateo Fumis (hackermater) - linkedin.com/in/mateo-gabriel-fumis
"""AndroidManifestExplorer: map the attack surface of an Android app from its AndroidManifest.xml.

The work is split in three stages so each can be used and tested on its own:

* ``analyze(path)`` parses the manifest and returns the findings as a plain dict
  (the same structure that ``-o`` writes as JSON).
* ``render(result, console)`` prints those findings with Rich.
* ``main()`` is the command-line interface.

``analyze_manifest(path, output_path)`` runs all of it, as earlier versions did.
"""
import argparse
import json
import re
import shlex
import sys
import xml.etree.ElementTree as ET
from itertools import product
from pathlib import Path

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

__version__ = "2.2.0"

console = Console(highlight=False)

ANDROID_NS = '{http://schemas.android.com/apk/res/android}'

# Descriptions are the first sentence of each permission's entry in the Android reference,
# verbatim: https://developer.android.com/reference/android/Manifest.permission

# Runtime permissions (protection level "dangerous" in the reference above).
DANGEROUS_PERMISSIONS = {
    'android.permission.READ_CALENDAR':                   "Allows an application to read the user's calendar data.",
    'android.permission.WRITE_CALENDAR':                  "Allows an application to write the user's calendar data.",
    'android.permission.CAMERA':                          "Required to be able to access the camera device.",
    'android.permission.READ_CONTACTS':                   "Allows an application to read the user's contacts data.",
    'android.permission.WRITE_CONTACTS':                  "Allows an application to write the user's contacts data.",
    'android.permission.GET_ACCOUNTS':                    "Allows access to the list of accounts in the Accounts Service.",
    'android.permission.ACCESS_FINE_LOCATION':            "Allows an app to access precise location.",
    'android.permission.ACCESS_COARSE_LOCATION':          "Allows an app to access approximate location.",
    'android.permission.ACCESS_BACKGROUND_LOCATION':      "Allows an app to access location in the background.",
    'android.permission.RECORD_AUDIO':                    "Allows an application to record audio.",
    'android.permission.READ_PHONE_STATE':                "Allows read only access to phone state, including the current cellular network information, the status of any ongoing calls, and a list of any PhoneAccounts registered on the device.",
    'android.permission.READ_PHONE_NUMBERS':              "Allows read access to the device's phone number(s), which is exposed to instant applications.",
    'android.permission.CALL_PHONE':                      "Allows an application to initiate a phone call without going through the Dialer user interface for the user to confirm the call.",
    'android.permission.READ_CALL_LOG':                   "Allows an application to read the user's call log.",
    'android.permission.WRITE_CALL_LOG':                  "Allows an application to write and read the user's call log data.",
    'com.android.voicemail.permission.ADD_VOICEMAIL':     "Allows an application to add voicemails into the system.",
    'android.permission.USE_SIP':                         "Allows an application to use SIP service.",
    'android.permission.PROCESS_OUTGOING_CALLS':          "Allows an application to see the number being dialed during an outgoing call with the option to redirect the call to a different number or abort the call altogether.",
    'android.permission.BODY_SENSORS':                    "Allows an application to access data from sensors that the user uses to measure what is happening inside their body, such as heart rate.",
    'android.permission.SEND_SMS':                        "Allows an application to send SMS messages.",
    'android.permission.RECEIVE_SMS':                     "Allows an application to receive SMS messages.",
    'android.permission.READ_SMS':                        "Allows an application to read SMS messages.",
    'android.permission.RECEIVE_WAP_PUSH':                "Allows an application to receive WAP push messages.",
    'android.permission.RECEIVE_MMS':                     "Allows an application to monitor incoming MMS messages.",
    'android.permission.READ_EXTERNAL_STORAGE':           "Allows an application to read from external storage.",
    'android.permission.WRITE_EXTERNAL_STORAGE':          "Allows an application to write to external storage.",
    'android.permission.READ_MEDIA_IMAGES':               "Allows an application to read image files from external storage.",
    'android.permission.READ_MEDIA_VIDEO':                "Allows an application to read video files from external storage.",
    'android.permission.READ_MEDIA_AUDIO':                "Allows an application to read audio files from external storage.",
    'android.permission.BLUETOOTH_SCAN':                  "Required to be able to discover and pair nearby Bluetooth devices.",
    'android.permission.BLUETOOTH_CONNECT':               "Required to be able to connect to paired Bluetooth devices.",
    'android.permission.UWB_RANGING':                     "Required to be able to range to devices using ultra-wideband.",
    'android.permission.ACTIVITY_RECOGNITION':            "Allows an application to recognize physical activity.",
    'android.permission.ACCEPT_HANDOVER':                 "Allows a calling app to continue a call which was started in another app.",
    'android.permission.ANSWER_PHONE_CALLS':              "Allows the app to answer an incoming phone call.",
    'android.permission.READ_MEDIA_VISUAL_USER_SELECTED': "Allows an application to read image or video files from external storage that a user has selected via the permission prompt photo picker.",
    'android.permission.ACCESS_MEDIA_LOCATION':           "Allows an application to access any geographic locations persisted in the user's shared collection.",
    'android.permission.BLUETOOTH_ADVERTISE':             "Required to be able to advertise to nearby Bluetooth devices.",
    'android.permission.NEARBY_WIFI_DEVICES':             "Required to be able to advertise and connect to nearby devices via Wi-Fi.",
    'android.permission.BODY_SENSORS_BACKGROUND':         "Allows an application to access data from sensors that the user uses to measure what is happening inside their body, such as heart rate.",
    'android.permission.POST_NOTIFICATIONS':              "Allows an app to post notifications",
    'android.permission.ACCESS_LOCAL_NETWORK':            "Required to be able to advertise and connect to local network devices.",
    'android.permission.RANGING':                         "Required to be able to range to devices using generic ranging module.",
}

# Not runtime permissions, but granted through special app access or restricted by
# Google Play policy, and worth a look in an assessment.
SPECIAL_PERMISSIONS = {
    'android.permission.MANAGE_EXTERNAL_STORAGE':  "Allows an application a broad access to external storage in scoped storage.",
    'android.permission.SYSTEM_ALERT_WINDOW':      "Allows an app to create windows using the type WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY, shown on top of all other apps.",
    'android.permission.REQUEST_INSTALL_PACKAGES': "Allows an application to request installing packages.",
    'android.permission.WRITE_SETTINGS':           "Allows an application to read or write the system settings.",
    'android.permission.PACKAGE_USAGE_STATS':      "Allows an application to collect component usage statistics",
    'android.permission.QUERY_ALL_PACKAGES':       "Allows query of any normal app on the device, regardless of manifest declarations.",
    'android.permission.SCHEDULE_EXACT_ALARM':     "Allows applications to use exact alarm APIs.",
}

# Component tag -> how to trigger it and how to show it.
COMPONENTS = {
    'activity':       {'cmd': 'am start -n',        'color': 'green',   'label': 'ACTIVITY'},
    'activity-alias': {'cmd': 'am start -n',        'color': 'green',   'label': 'ACTIVITY-ALIAS'},
    'receiver':       {'cmd': 'am broadcast -n',     'color': 'magenta', 'label': 'RECEIVER'},
    'service':        {'cmd': 'am startservice -n',  'color': 'blue',    'label': 'SERVICE'},
    'provider':       {'cmd': 'content query --uri', 'color': 'red',     'label': 'PROVIDER'},
}

SEVERITY_ORDER = {"CRITICAL": 0, "WARN": 1, "INFO": 2}


class ManifestError(Exception):
    """The manifest can't be read or parsed."""


# --------------------------------------------------------------------------
# Parsing helpers
# --------------------------------------------------------------------------

def get_attr(element, attr_name):
    return element.get(f"{ANDROID_NS}{attr_name}")


def resolve_class_name(name, package_name):
    """Expand a manifest class name ('.Foo', 'Foo' or 'com.x.Foo') to a full class name."""
    if name.startswith('.'):
        return f"{package_name}{name}"
    if '.' not in name:
        return f"{package_name}.{name}"
    return name


PATH_ATTRS = ('path', 'pathPrefix', 'pathPattern', 'pathSuffix', 'pathAdvancedPattern')
SSP_ATTRS = ('ssp', 'sspPrefix', 'sspPattern', 'sspSuffix', 'sspAdvancedPattern')
CATEGORY_DEFAULT = 'android.intent.category.DEFAULT'


def sample_from_pattern(pattern, advanced=False):
    """A concrete string matched by an Android pathPattern (or, with advanced, pathAdvancedPattern).

    '.*' becomes 'test', '.' becomes 'a', and a character followed by '*' or '+' is kept once.
    A backslash makes the next character literal; apktool output often shows it doubled ('\\\\.').
    Advanced patterns also support '[...]' (first character of the class) and '{n}'.
    """
    out = []
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == '\\':
            while i < n and pattern[i] == '\\':
                i += 1
            if i < n:
                out.append(pattern[i])
                i += 1
            continue
        if c == '.':
            if i + 1 < n and pattern[i + 1] in '*+':
                out.append('test')
                i += 2
            else:
                out.append('a')
                i += 1
            continue
        if advanced and c == '[':
            end = pattern.find(']', i + 1)
            if end != -1:
                body = pattern[i + 1:end]
                out.append('a' if not body or body.startswith('^') else body[0])
                i = end + 1
                continue
        if advanced and c == '{':
            end = pattern.find('}', i + 1)
            if end != -1:
                count = _sdk_int(pattern[i + 1:end].split(',')[0])
                if out and count is not None:
                    out.append(out.pop() * count)
                i = end + 1
                continue
        if c in '*+':
            # Quantifier on the previous character, which is already there once.
            i += 1
            continue
        out.append(c)
        i += 1
    return ''.join(out)


def _sample_host(host):
    """'*.example.com' -> 'test.example.com'; '*' -> 'example.com'."""
    if host == '*':
        return 'example.com'
    if host.startswith('*'):
        return 'test' + host[1:]
    return host


def _path_forms(kind, value, is_ssp=False):
    """(as declared, concrete sample) for one path or ssp attribute."""
    base = kind[3:].lower() if is_ssp else kind[4:].lower()   # '', 'prefix', 'pattern', 'suffix', 'advancedpattern'
    if base == 'suffix':
        display = ('*' if is_ssp or value.startswith('/') else '/*') + value
        sample = ('test' if is_ssp else '/test') + value
    elif base == 'pattern':
        display, sample = value, sample_from_pattern(value)
    elif base == 'advancedpattern':
        display, sample = value, sample_from_pattern(value, advanced=True)
    else:
        display, sample = value, value
    if not is_ssp and sample and not sample.startswith('/'):
        sample = '/' + sample
    return display, sample


def _sq(value):
    """Single-quote a value for the device shell."""
    return "'" + value.replace("'", "'\\''") + "'"


def _adb_shell(device_cmd):
    """Wrap a device command so the host shell passes it to 'adb shell' unchanged."""
    if any(c in device_cmd for c in '"$`\\'):
        return "adb shell " + shlex.quote(device_cmd)
    return f'adb shell "{device_cmd}"'


def _am_start(action, target, uri=None, mime=None, explicit=False):
    parts = ["am start -W -a", action]
    if uri is not None:
        parts += ["-d", _sq(uri)]
    if mime is not None:
        parts += ["-t", _sq(mime)]
    parts += ["-n", target] if explicit else [target]
    return _adb_shell(" ".join(parts))


def _dedupe(items):
    return list(dict.fromkeys(items))


def analyze_deep_links(activity_node, package_name, component=None):
    """Deep links and MIME-type intents an activity accepts, with a command to test each one.

    All <data> elements of an intent filter are combined, as Android does. Test URIs replace
    wildcards and patterns with concrete values. When the filter lacks the DEFAULT category,
    implicit intents can't reach it, so the command names the component (if given) explicitly.
    """
    results = []

    for intent in activity_node.findall('intent-filter'):
        data_tags = intent.findall('data')
        if not data_tags:
            continue

        schemes, authorities, paths, ssps, mime_types = [], [], [], [], []
        for data in data_tags:
            scheme, host, mime = get_attr(data, 'scheme'), get_attr(data, 'host'), get_attr(data, 'mimeType')
            if scheme:
                schemes.append(scheme)
            if host:   # Android ignores a port without a host
                authorities.append((host, get_attr(data, 'port')))
            if mime:
                mime_types.append(mime)
            paths += [(a, get_attr(data, a)) for a in PATH_ATTRS if get_attr(data, a)]
            ssps += [(a, get_attr(data, a)) for a in SSP_ATTRS if get_attr(data, a)]
        schemes, authorities, paths, ssps, mime_types = map(_dedupe, (schemes, authorities, paths, ssps, mime_types))

        actions = [get_attr(a, 'name') for a in intent.findall('action') if get_attr(a, 'name')] \
            or ['android.intent.action.VIEW']
        categories = [get_attr(c, 'name') for c in intent.findall('category')]
        has_default = CATEGORY_DEFAULT in categories
        explicit = not has_default and component is not None
        target = f"{package_name}/{component}" if explicit else package_name

        # (URI as declared, concrete test URI)
        uris = []
        for scheme in schemes:
            for host, port in authorities:
                port_part = f":{port}" if port else ""
                shown, test = f"{scheme}://{host}{port_part}", f"{scheme}://{_sample_host(host)}{port_part}"
                if paths:
                    for kind, value in paths:
                        path_shown, path_test = _path_forms(kind, value)
                        uris.append((shown + path_shown, test + path_test))
                else:
                    uris.append((shown, test))
            for kind, value in ssps:
                ssp_shown, ssp_test = _path_forms(kind, value, is_ssp=True)
                uris.append((f"{scheme}:{ssp_shown}", f"{scheme}:{ssp_test}"))
            if not authorities and not ssps:
                uris.append((f"{scheme}://", f"{scheme}://"))
        uris = _dedupe(uris)

        if uris:
            for action, (shown, test), mime in product(actions, uris, mime_types or [None]):
                entry = {"uri": shown, "test_uri": test}
                if mime is not None:
                    entry["mime_type"] = mime
                entry.update({
                    "action": action,
                    "has_default_category": has_default,
                    "attack_command": _am_start(action, target, test, mime, explicit),
                })
                results.append(entry)
        elif mime_types:
            for action, mime in product(actions, mime_types):
                results.append({
                    "mime_type": mime, "action": action,
                    "has_default_category": has_default,
                    "attack_command": _am_start(action, target, mime=mime, explicit=explicit),
                })

    return results


def effective_permission(node, app_permission):
    """The permission that protects a component, and where it comes from.

    A component's android:permission falls back to <application android:permission>.
    Returns (permission, source) with source 'component', 'application' or None.
    """
    own = get_attr(node, 'permission')
    if own:
        return own, 'component'
    if app_permission:
        return app_permission, 'application'
    return None, None


def _sdk_int(value):
    """'21' -> 21; codenames of preview SDKs and missing values -> None."""
    try:
        return int(str(value).strip().strip("'\""))
    except (TypeError, ValueError):
        return None


def read_sdk_levels(root, manifest_path, min_sdk=None, target_sdk=None):
    """minSdkVersion and targetSdkVersion of the app, and where they came from.

    Looks at <uses-sdk> first, then at apktool.yml next to the manifest (apktool
    moves <uses-sdk> there when it decodes an APK). min_sdk and target_sdk, from
    the command line, override both.
    """
    levels = {"minSdkVersion": None, "targetSdkVersion": None}
    sources = []

    uses_sdk = root.find('uses-sdk')
    if uses_sdk is not None:
        for key in levels:
            levels[key] = _sdk_int(get_attr(uses_sdk, key))
        if any(v is not None for v in levels.values()):
            sources.append("uses-sdk")

    if all(v is None for v in levels.values()):
        apktool_yml = Path(manifest_path).with_name("apktool.yml")
        try:
            text = apktool_yml.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        for key in levels:
            m = re.search(rf"^\s*{key}:\s*['\"]?(\d+)", text, re.M)
            if m:
                levels[key] = int(m.group(1))
        if any(v is not None for v in levels.values()):
            sources.append("apktool.yml")

    overridden = False
    for key, value in (("minSdkVersion", min_sdk), ("targetSdkVersion", target_sdk)):
        if value is not None:
            levels[key] = value
            overridden = True
    if overridden:
        sources.append("command line")

    levels["source"] = ", ".join(sources) or None
    return levels


def _effective_target_sdk(sdk):
    """Android uses minSdkVersion as the target when no targetSdkVersion is declared."""
    target = sdk.get("targetSdkVersion")
    return target if target is not None else sdk.get("minSdkVersion")


def exported_reason(comp_type, node, sdk):
    """Why a component is exported: 'explicit', 'intent-filter', 'sdk-default', or None if it isn't.

    Without android:exported, activities, services and receivers are exported when they
    have an intent filter. Providers are exported by default when the app targets
    SDK 16 or lower (the framework checks targetSdkVersion; the docs also mention
    minSdkVersion, which only matters when no target is declared).
    """
    exported = get_attr(node, 'exported')
    if exported == 'true':
        return 'explicit'
    if exported is not None:
        return None
    if comp_type == 'provider':
        target = _effective_target_sdk(sdk)
        if target is not None and target <= 16:
            return 'sdk-default'
        return None
    if node.find('intent-filter') is not None:
        return 'intent-filter'
    return None


def _intent_filters(node):
    """Actions, categories and MIME types of each intent filter of a component."""
    intent_filters = []
    for intent in node.findall('intent-filter'):
        actions    = [get_attr(a, 'name') for a in intent.findall('action')   if get_attr(a, 'name')]
        categories = [get_attr(c, 'name') for c in intent.findall('category') if get_attr(c, 'name')]
        mime_types = [get_attr(d, 'mimeType') for d in intent.findall('data') if get_attr(d, 'mimeType')]
        if actions or categories or mime_types:
            entry_if = {}
            if actions:    entry_if["actions"]    = actions
            if categories: entry_if["categories"] = categories
            if mime_types: entry_if["mime_types"] = mime_types
            intent_filters.append(entry_if)
    return intent_filters


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

def _app_flags(root, app_tag):
    flags = {}
    shared_user_id = root.get(f"{ANDROID_NS}sharedUserId")
    if shared_user_id:
        flags["sharedUserId"] = shared_user_id
    if app_tag is not None:
        for key in ("debuggable", "allowBackup", "testOnly", "usesCleartextTraffic", "networkSecurityConfig"):
            val = get_attr(app_tag, key)
            if val is not None:
                flags[key] = val
    return flags


PERMISSION_TAGS = ('uses-permission', 'uses-permission-sdk-23')


def _requested_permissions(root):
    """Dangerous and special permissions the app requests, and any maxSdkVersion limits.

    Reads <uses-permission> and <uses-permission-sdk-23> in document order.
    Returns (dangerous, special, max_sdk) where max_sdk maps a permission to its maxSdkVersion.
    """
    dangerous, special, max_sdk = [], [], {}
    for tag in root:
        if tag.tag not in PERMISSION_TAGS:
            continue
        name = get_attr(tag, 'name')
        if name in DANGEROUS_PERMISSIONS:
            group = dangerous
        elif name in SPECIAL_PERMISSIONS:
            group = special
        else:
            continue
        if name not in group:
            group.append(name)
        limit = _sdk_int(get_attr(tag, 'maxSdkVersion'))
        if limit is not None:
            max_sdk[name] = max(limit, max_sdk.get(name, limit))
    return dangerous, special, max_sdk


def _provider_commands(authority, package_name):
    cmd = COMPONENTS['provider']['cmd']
    return {
        "authority":   authority,
        "adb_command": f"adb shell {cmd} content://{authority}/",
        "sqli_test":   f"adb shell {cmd} content://{authority}/ --where \"1=1\"",
        "lfi_test":    f"adb shell content read --uri content://{authority}/../../../../../../data/data/{package_name}/databases/",
    }


def _provider_entry(node, full_name, permission, permission_source, package_name):
    authority = get_attr(node, 'authorities')
    # A provider's read and write permissions fall back to its android:permission,
    # which itself falls back to <application android:permission>.
    read_permission = get_attr(node, 'readPermission') or permission
    write_permission = get_attr(node, 'writePermission') or permission
    grant_uri = get_attr(node, 'grantUriPermissions')

    path_perms = []
    for pp in node.findall('path-permission'):
        path_perms.append({
            "path": get_attr(pp, 'path') or get_attr(pp, 'pathPrefix') or get_attr(pp, 'pathPattern'),
            "readPermission": get_attr(pp, 'readPermission'),
            "writePermission": get_attr(pp, 'writePermission'),
        })

    entry = {
        "type": "provider", "name": full_name,
        "permission": permission,
        "permission_source": permission_source,
        "readPermission": read_permission,
        "writePermission": write_permission,
        "grantUriPermissions": grant_uri,
    }
    authorities = [a.strip() for a in (authority or '').split(';') if a.strip()]
    commands = [_provider_commands(a, package_name) for a in authorities]
    entry["authorities"] = authorities
    if commands:
        # The first authority's commands stay at the top level for existing JSON consumers.
        entry.update({k: v for k, v in commands[0].items() if k != "authority"})
    entry["commands"] = commands
    if path_perms:
        entry["path_permissions"] = path_perms
    return entry


def _component_entry(comp_type, node, full_name, permission, permission_source, package_name):
    entry = {
        "type": comp_type, "name": full_name,
        "permission": permission,
        "permission_source": permission_source,
        "intent_filters": _intent_filters(node),
        "adb_command": f"adb shell {COMPONENTS[comp_type]['cmd']} {package_name}/{full_name}",
    }
    if comp_type == 'activity-alias':
        target_activity = get_attr(node, 'targetActivity')
        if target_activity:
            entry["targetActivity"] = resolve_class_name(target_activity, package_name)

    if comp_type in ('activity', 'activity-alias') and node.find('intent-filter') is not None:
        deep_links = analyze_deep_links(node, package_name, full_name)
        if deep_links:
            entry["deep_links"] = deep_links
    return entry


def _attack_surface(app_tag, package_name, sdk):
    surface = []
    if app_tag is None:
        return surface
    app_permission = get_attr(app_tag, 'permission')
    for comp_type in COMPONENTS:
        for node in app_tag.findall(comp_type):
            name = get_attr(node, 'name')
            if not name:
                continue
            if get_attr(node, 'enabled') == 'false':
                continue

            reason = exported_reason(comp_type, node, sdk)
            if reason is None:
                continue

            full_name = resolve_class_name(name, package_name)
            permission, permission_source = effective_permission(node, app_permission)
            if comp_type == 'provider':
                entry = _provider_entry(node, full_name, permission, permission_source, package_name)
            else:
                entry = _component_entry(comp_type, node, full_name, permission, permission_source, package_name)
            surface.append(_with_reason(entry, reason))
    return surface


def _with_reason(entry, reason):
    """Insert "exported_reason" right after "name" so the JSON reads in a natural order."""
    out = {}
    for key, value in entry.items():
        out[key] = value
        if key == "name":
            out["exported_reason"] = reason
    return out


def _providers_with_unknown_export(app_tag, sdk):
    """Providers without android:exported whose default can't be decided (SDK levels unknown)."""
    if app_tag is None or _effective_target_sdk(sdk) is not None:
        return 0
    return sum(1 for node in app_tag.findall('provider')
               if get_attr(node, 'exported') is None and get_attr(node, 'enabled') != 'false')


def _parse(manifest_path):
    try:
        return ET.parse(manifest_path).getroot()
    except FileNotFoundError:
        raise ManifestError(f"File not found: {manifest_path}") from None
    except IsADirectoryError:
        raise ManifestError(f"Expected a file, got a directory: {manifest_path}") from None
    except ET.ParseError:
        raise ManifestError("Not a valid XML file. Did you decompile it with APKtool/Jadx?") from None


def analyze(manifest_path, min_sdk=None, target_sdk=None):
    """Parse a decoded AndroidManifest.xml and return the findings.

    min_sdk and target_sdk override the SDK levels found in the manifest or apktool.yml.
    Raises ManifestError if the file can't be read or parsed.
    """
    root = _parse(manifest_path)
    package_name = root.get('package') or "unknown.package"
    app_tag = root.find('application')
    sdk = read_sdk_levels(root, manifest_path, min_sdk, target_sdk)
    dangerous, special, max_sdk = _requested_permissions(root)

    return {
        "package": package_name,
        "sdk": sdk,
        "app_flags": _app_flags(root, app_tag),
        "dangerous_permissions": dangerous,
        "special_permissions": special,
        "permission_max_sdk": max_sdk,
        "attack_surface": _attack_surface(app_tag, package_name, sdk),
        "_manifest_path": str(manifest_path),
        "_providers_unknown_export": _providers_with_unknown_export(app_tag, sdk),
    }


def to_json(result):
    """The JSON-ready part of a result: private keys (starting with '_') are left out."""
    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if not k.startswith('_')}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value
    return clean(result)


def write_json(result, output_path):
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(to_json(result), f, indent=2)


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

def _sdk_summary(sdk):
    if sdk.get("minSdkVersion") is None and sdk.get("targetSdkVersion") is None:
        return "[dim]unknown (no <uses-sdk> or apktool.yml found)[/dim]"
    parts = []
    for label, key in (("minSdk", "minSdkVersion"), ("targetSdk", "targetSdkVersion")):
        value = sdk.get(key)
        parts.append(f"{label} [cyan]{value if value is not None else '?'}[/cyan]")
    return " · ".join(parts) + f"  [dim]({escape(sdk.get('source') or '')})[/dim]"


def _flag_rows(flags, package_name):
    rows = []
    if flags.get("sharedUserId"):
        rows.append(("sharedUserId", flags["sharedUserId"], "yellow", "WARN",
                     "Shares UID with other apps — check companion packages for privilege escalation."))
    if flags.get("debuggable") == 'true':
        rows.append(("debuggable", "true", "red", "CRITICAL",
                     "Potential data extraction and RCE."))
    if flags.get("allowBackup") == 'true':
        rows.append(("allowBackup", "true", "red", "CRITICAL",
                     f"Potential data theft via 'adb backup {escape(package_name)}'."))
    if flags.get("testOnly") == 'true':
        rows.append(("testOnly", "true", "blue", "INFO", "Test/Debug APK."))
    if flags.get("usesCleartextTraffic") == 'true':
        rows.append(("usesCleartextTraffic", "true", "yellow", "WARN",
                     "App permits cleartext HTTP traffic (MITM risk)."))
    if flags.get("networkSecurityConfig"):
        rows.append(("networkSecurityConfig", flags["networkSecurityConfig"], "yellow", "INFO",
                     "Review custom network security policy."))
    rows.sort(key=lambda r: SEVERITY_ORDER.get(r[3], 99))
    return rows


def _render_flags(console, result):
    rows = _flag_rows(result["app_flags"], result["package"])
    if not rows:
        return
    console.print(Rule("[bold cyan]App Flags[/bold cyan]", style="cyan"))
    table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold white",
                  padding=(0, 1), expand=False)
    table.add_column("Severity", style="bold", min_width=8)
    table.add_column("Flag", style="bold white", min_width=24)
    table.add_column("Value", min_width=8)
    table.add_column("Note")
    for flag, value, color, severity, note in rows:
        table.add_row(
            f"[{color}]{severity}[/{color}]",
            flag,
            f"[{color}]{escape(value)}[/{color}]",
            note,
        )
    console.print(table)


def _render_permissions(console, result):
    max_sdk = result.get("permission_max_sdk") or {}
    groups = (
        ("Dangerous Permissions", result["dangerous_permissions"], DANGEROUS_PERMISSIONS),
        ("Special & Sensitive Permissions", result.get("special_permissions") or [], SPECIAL_PERMISSIONS),
    )
    for title, perms, descriptions in groups:
        if not perms:
            continue
        console.print(Rule(f"[bold yellow]{title}[/bold yellow]", style="yellow"))
        table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold white",
                      padding=(0, 1), expand=False)
        table.add_column("#", style="dim", min_width=3)
        table.add_column("Permission", style="yellow")
        table.add_column("Description", style="dim")
        for i, p in enumerate(perms, 1):
            description = escape(descriptions.get(p, ""))
            if p in max_sdk:
                description += f"  [cyan](only up to SDK {max_sdk[p]})[/cyan]"
            table.add_row(str(i), p, description)
        console.print(table)


def _append_permission(lines, permission, inherited):
    lines.append(permission, style="yellow")
    if inherited:
        lines.append("  (from <application>)", style="dim")
    lines.append("  (check if custom/weak)\n", style="dim")


def _append_default_warning(lines, deep_link):
    if deep_link.get("has_default_category") is False:
        lines.append("      ! no DEFAULT category: implicit intents (e.g. from a browser) can't reach it; "
                     "the command below names the component\n", style="yellow")


def _component_panel(entry):
    """Rich panel for one exported component."""
    comp_type = entry["type"]
    info = COMPONENTS[comp_type]
    color, label = info['color'], info['label']
    lines = Text()

    reason = entry.get("exported_reason")
    if reason == 'intent-filter':
        lines.append("  Exported    : ", style="dim")
        lines.append("implicitly (has an intent-filter, no android:exported)\n", style="yellow")
    elif reason == 'sdk-default':
        lines.append("  Exported    : ", style="dim")
        lines.append("by default (targetSdkVersion ≤ 16, no android:exported)\n", style="yellow")

    inherited = entry.get("permission_source") == 'application'
    if comp_type == 'provider' and (entry.get("readPermission") or entry.get("writePermission")):
        for label_text, key, verb in (("Read perm   : ", "readPermission", "read"),
                                      ("Write perm  : ", "writePermission", "write")):
            lines.append("  " + label_text, style="dim")
            value = entry.get(key)
            if value:
                _append_permission(lines, value, inherited and value == entry.get("permission"))
            else:
                lines.append("NONE  ", style="bold red")
                lines.append(f"(any app can {verb})\n", style="red")
    else:
        lines.append("  Permission  : ", style="dim")
        permission = entry.get("permission")
        if permission:
            _append_permission(lines, permission, inherited)
        else:
            lines.append("NONE  ", style="bold red")
            lines.append("(High Risk)\n", style="red")

    if comp_type == 'provider':
        if entry.get("grantUriPermissions") == 'true':
            lines.append("  grantUriPermissions: true  ", style="dim")
            lines.append("Any app can be granted temporary URI access.\n", style="yellow")
        path_perms = entry.get("path_permissions")
        if path_perms:
            lines.append(f"  path-permission      : {len(path_perms)} element(s)  ", style="dim")
            lines.append("Review for permission bypass.\n", style="yellow")
        commands = entry.get("commands") or []
        if not commands:
            lines.append("  Authorities : ", style="dim")
            lines.append("none declared (no content URI to test)\n", style="yellow")
        for cmds in commands:
            lines.append("\n")
            if len(commands) > 1:
                lines.append("  Authority   : ", style="dim")
                lines.append(cmds["authority"] + "\n", style="yellow")
            lines.append("  $ " + cmds["adb_command"] + "\n", style="dim cyan")
            lines.append("  $ " + cmds["sqli_test"] + "  ", style="dim cyan")
            lines.append("[SQLi test]\n", style="dim yellow")
            lines.append("  $ " + cmds["lfi_test"] + "  ", style="dim cyan")
            lines.append("[LFI test]\n", style="dim yellow")
    else:
        lines.append("\n")
        if entry.get("targetActivity"):
            lines.append("  Target      : ", style="dim")
            lines.append(entry["targetActivity"] + "\n", style="yellow")
        lines.append("  $ " + entry["adb_command"] + "\n", style="dim cyan")

        deep_links = entry.get("deep_links") or []
        uri_links  = [dl for dl in deep_links if dl.get("uri")]
        mime_links = [dl for dl in deep_links if not dl.get("uri")]
        if uri_links:
            lines.append("\n  Deep Links:\n", style="bold cyan")
            for dl in uri_links:
                lines.append("  [★] ", style="bold green")
                lines.append(dl["uri"] + "\n", style="bright_green")
                _append_default_warning(lines, dl)
                lines.append("      $ " + dl["attack_command"] + "\n", style="dim cyan")
        if mime_links:
            lines.append("\n  MIME-Type Intents:\n", style="bold magenta")
            for dl in mime_links:
                lines.append("  [✉] ", style="bold magenta")
                lines.append(f"{dl['action']}  ", style="bright_magenta")
                lines.append(f"({dl['mime_type']})\n", style="white")
                _append_default_warning(lines, dl)
                lines.append("      $ " + dl["attack_command"] + "\n", style="dim cyan")

    return Panel(
        lines,
        title=f"[bold {color}][{label}][/bold {color}]  [white]{escape(entry['name'])}[/white]",
        border_style=color,
        padding=(0, 1),
        expand=True,
    )


def render(result, console, output_path=None):
    """Print the findings of analyze() to a Rich console."""
    console.print(Panel(
        f"[bold white]Package:[/bold white] [cyan]{escape(result['package'])}[/cyan]\n"
        f"[bold white]SDK    :[/bold white] {_sdk_summary(result.get('sdk') or {})}",
        title="[bold cyan]AndroidManifestExplorer[/bold cyan]",
        subtitle=f"[dim]{escape(result.get('_manifest_path', ''))}[/dim]",
        border_style="cyan",
        expand=True,
        padding=(0, 2),
    ))
    console.print()
    unknown = result.get("_providers_unknown_export")
    if unknown:
        console.print(f"  [yellow]Note:[/yellow] {unknown} provider(s) have no android:exported and the SDK levels are unknown. "
                      "Providers are exported by default when targetSdkVersion is 16 or lower; "
                      "pass [cyan]--target-sdk[/cyan] (or keep apktool.yml next to the manifest) to check them.\n")

    _render_flags(console, result)
    _render_permissions(console, result)

    console.print(Rule("[bold green]Attack Surface[/bold green]", style="green"))
    console.print()
    for entry in result["attack_surface"]:
        console.print(_component_panel(entry))
    if not result["attack_surface"]:
        console.print("  [dim]No exported components found.[/dim]\n")

    console.print()
    summary_parts = [
        f"[bold]{len(result['attack_surface'])}[/bold] component(s) found",
        f"[bold]{len(result['dangerous_permissions'])}[/bold] dangerous permission(s)",
    ]
    if result.get("special_permissions"):
        summary_parts.append(f"[bold]{len(result['special_permissions'])}[/bold] special permission(s)")
    if output_path:
        summary_parts.append(f"output → [cyan]{escape(str(output_path))}[/cyan]")
    console.print(Rule(f"[dim]{' · '.join(summary_parts)}[/dim]", style="dim"))


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

def analyze_manifest(manifest_path, output_path=None, console=None, min_sdk=None, target_sdk=None):
    """Analyze a manifest, print the findings and optionally save them as JSON.

    Returns the result of analyze(). Raises ManifestError if the manifest can't be read.
    """
    out = console if console is not None else globals()['console']
    result = analyze(manifest_path, min_sdk=min_sdk, target_sdk=target_sdk)
    render(result, out, output_path)
    if output_path:
        write_json(result, output_path)
    return result


def build_parser():
    parser = argparse.ArgumentParser(prog='AndroidManifestExplorer',
                                     description='AndroidManifestExplorer - Mobile Security Tool')
    parser.add_argument('-f', '--file', required=True, help='Path to AndroidManifest.xml (Decompiled with APKtool/Jadx)')
    parser.add_argument('-o', '--output', help='Save results to a JSON file')
    parser.add_argument('--min-sdk', type=int, metavar='N', help='Override minSdkVersion (read from <uses-sdk> or apktool.yml otherwise)')
    parser.add_argument('--target-sdk', type=int, metavar='N', help='Override targetSdkVersion (read from <uses-sdk> or apktool.yml otherwise)')
    parser.add_argument('--debug', action='store_true', help='Show the full traceback on unexpected errors')
    parser.add_argument('-V', '--version', action='version', version=f'%(prog)s {__version__}')
    return parser


def main(argv=None):
    """Command-line entry point. Returns the exit code."""
    args = build_parser().parse_args(argv)
    try:
        analyze_manifest(args.file, args.output, min_sdk=args.min_sdk, target_sdk=args.target_sdk)
    except ManifestError as e:
        console.print(f"[bold red][!] Error:[/bold red] {escape(str(e))}")
        return 1
    except Exception as e:  # noqa: BLE001 - report anything else cleanly unless --debug
        if args.debug:
            raise
        console.print(f"[bold red][!] Unexpected error:[/bold red] {escape(str(e))}  [dim](run with --debug for the traceback)[/dim]")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
