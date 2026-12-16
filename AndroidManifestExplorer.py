#!/usr/bin/env python3
# Author: Mateo Fumis (hackermater) - linkedin.com/in/mateo-gabriel-fumis
"""AndroidManifestExplorer: map the attack surface of an Android app from its AndroidManifest.xml.

The work is split in three stages so each can be used and tested on its own:

* ``analyze(path)`` parses the manifest and returns the findings as a plain dict
  (the same structure that ``-o`` writes as JSON).
* ``render(result, console)`` prints those findings with Rich; ``format_report(result, fmt)``
  turns them into a JSON, SARIF, Markdown or HTML report.
* ``main()`` is the command-line interface.

``analyze_manifest(path, output_path)`` runs all of it, as earlier versions did.
"""
import argparse
import html
import io
import json
import re
import shlex
import sys
import xml.etree.ElementTree as ET
from itertools import product
from xml.parsers import expat
from pathlib import Path

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

__version__ = "2.3.0"

console = Console(highlight=False)
error_console = Console(stderr=True, highlight=False)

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


def _names(text):
    """Permission names from a whitespace-separated list; a name without a dot is android.permission.<name>."""
    return [n if '.' in n else f'android.permission.{n}' for n in text.split()]


def _by_level(groups):
    return {name: level for level, text in groups.items() for name in _names(text)}


# Protection level of each platform permission, as the "Protection level:" line of its entry
# in the Android reference linked above gives it.
SYSTEM_PERMISSION_LEVELS = _by_level({
    'internal|role': """
        EXECUTE_APP_ACTION LAUNCH_CAPTURE_CONTENT_ACTIVITY_FOR_NOTE MANAGE_DEVICE_LOCK_STATE
        MANAGE_DEVICE_POLICY_ACCESSIBILITY MANAGE_DEVICE_POLICY_ACCOUNT_MANAGEMENT
        MANAGE_DEVICE_POLICY_ACROSS_USERS MANAGE_DEVICE_POLICY_ACROSS_USERS_FULL
        MANAGE_DEVICE_POLICY_ACROSS_USERS_SECURITY_CRITICAL MANAGE_DEVICE_POLICY_AIRPLANE_MODE
        MANAGE_DEVICE_POLICY_APPS_CONTROL MANAGE_DEVICE_POLICY_APP_FUNCTIONS
        MANAGE_DEVICE_POLICY_APP_RESTRICTIONS MANAGE_DEVICE_POLICY_APP_USER_DATA
        MANAGE_DEVICE_POLICY_ASSIST_CONTENT MANAGE_DEVICE_POLICY_AUDIO_OUTPUT
        MANAGE_DEVICE_POLICY_AUTOFILL MANAGE_DEVICE_POLICY_BACKUP_SERVICE
        MANAGE_DEVICE_POLICY_BLOCK_UNINSTALL MANAGE_DEVICE_POLICY_BLUETOOTH
        MANAGE_DEVICE_POLICY_BUGREPORT MANAGE_DEVICE_POLICY_CALLS MANAGE_DEVICE_POLICY_CAMERA
        MANAGE_DEVICE_POLICY_CAMERA_TOGGLE MANAGE_DEVICE_POLICY_CERTIFICATES
        MANAGE_DEVICE_POLICY_COMMON_CRITERIA_MODE MANAGE_DEVICE_POLICY_CONTENT_PROTECTION
        MANAGE_DEVICE_POLICY_DEBUGGING_FEATURES MANAGE_DEVICE_POLICY_DEFAULT_SMS
        MANAGE_DEVICE_POLICY_DEVICE_IDENTIFIERS MANAGE_DEVICE_POLICY_DISPLAY
        MANAGE_DEVICE_POLICY_FACTORY_RESET MANAGE_DEVICE_POLICY_FUN MANAGE_DEVICE_POLICY_INPUT_METHODS
        MANAGE_DEVICE_POLICY_INSTALL_UNKNOWN_SOURCES MANAGE_DEVICE_POLICY_KEEP_UNINSTALLED_PACKAGES
        MANAGE_DEVICE_POLICY_KEYGUARD MANAGE_DEVICE_POLICY_LOCALE MANAGE_DEVICE_POLICY_LOCATION
        MANAGE_DEVICE_POLICY_LOCK MANAGE_DEVICE_POLICY_LOCK_CREDENTIALS MANAGE_DEVICE_POLICY_LOCK_TASK
        MANAGE_DEVICE_POLICY_MANAGED_SUBSCRIPTIONS MANAGE_DEVICE_POLICY_METERED_DATA
        MANAGE_DEVICE_POLICY_MICROPHONE MANAGE_DEVICE_POLICY_MICROPHONE_TOGGLE
        MANAGE_DEVICE_POLICY_MOBILE_NETWORK MANAGE_DEVICE_POLICY_MODIFY_USERS MANAGE_DEVICE_POLICY_MTE
        MANAGE_DEVICE_POLICY_NEARBY_COMMUNICATION MANAGE_DEVICE_POLICY_NETWORK_LOGGING
        MANAGE_DEVICE_POLICY_ORGANIZATION_IDENTITY MANAGE_DEVICE_POLICY_OVERRIDE_APN
        MANAGE_DEVICE_POLICY_PACKAGE_STATE MANAGE_DEVICE_POLICY_PHYSICAL_MEDIA
        MANAGE_DEVICE_POLICY_PRINTING MANAGE_DEVICE_POLICY_PRIVATE_DNS MANAGE_DEVICE_POLICY_PROFILES
        MANAGE_DEVICE_POLICY_PROFILE_INTERACTION MANAGE_DEVICE_POLICY_PROXY
        MANAGE_DEVICE_POLICY_QUERY_SYSTEM_UPDATES MANAGE_DEVICE_POLICY_RESET_PASSWORD
        MANAGE_DEVICE_POLICY_RESTRICT_PRIVATE_DNS MANAGE_DEVICE_POLICY_RUNTIME_PERMISSIONS
        MANAGE_DEVICE_POLICY_RUN_IN_BACKGROUND MANAGE_DEVICE_POLICY_SAFE_BOOT
        MANAGE_DEVICE_POLICY_SCREEN_CAPTURE MANAGE_DEVICE_POLICY_SCREEN_CONTENT
        MANAGE_DEVICE_POLICY_SECURITY_LOGGING MANAGE_DEVICE_POLICY_SETTINGS MANAGE_DEVICE_POLICY_SMS
        MANAGE_DEVICE_POLICY_STATUS_BAR MANAGE_DEVICE_POLICY_SUPPORT_MESSAGE
        MANAGE_DEVICE_POLICY_SUSPEND_PERSONAL_APPS MANAGE_DEVICE_POLICY_SYSTEM_APPS
        MANAGE_DEVICE_POLICY_SYSTEM_DIALOGS MANAGE_DEVICE_POLICY_SYSTEM_UPDATES
        MANAGE_DEVICE_POLICY_THREAD_NETWORK MANAGE_DEVICE_POLICY_TIME
        MANAGE_DEVICE_POLICY_UNIVERSAL_CLIPBOARD MANAGE_DEVICE_POLICY_USB_DATA_SIGNALLING
        MANAGE_DEVICE_POLICY_USB_FILE_TRANSFER MANAGE_DEVICE_POLICY_USERS MANAGE_DEVICE_POLICY_VPN
        MANAGE_DEVICE_POLICY_WALLPAPER MANAGE_DEVICE_POLICY_WIFI MANAGE_DEVICE_POLICY_WINDOWS
        MANAGE_DEVICE_POLICY_WIPE_DATA PROVIDE_OWN_AUTOFILL_SUGGESTIONS QUERY_APP_USAGE
    """,
    'normal': """
        ACCESS_HIDDEN_PROFILES ACCESS_LOCATION_EXTRA_COMMANDS ACCESS_NETWORK_STATE
        ACCESS_NOTIFICATION_POLICY ACCESS_WIFI_STATE BLUETOOTH BLUETOOTH_ADMIN BROADCAST_STICKY
        CALL_COMPANION_APP CAPTURE_KEYBOARD CHANGE_NETWORK_STATE CHANGE_WIFI_MULTICAST_STATE
        CHANGE_WIFI_STATE CREDENTIAL_MANAGER_QUERY_CANDIDATE_CREDENTIALS
        CREDENTIAL_MANAGER_SET_ALLOWED_PROVIDERS CREDENTIAL_MANAGER_SET_ORIGIN DETECT_SCREEN_CAPTURE
        DETECT_SCREEN_RECORDING DISABLE_KEYGUARD ENFORCE_UPDATE_OWNERSHIP EXECUTE_APP_FUNCTIONS
        EXPAND_STATUS_BAR FOREGROUND_SERVICE GET_PACKAGE_SIZE HIGH_SAMPLING_RATE_SENSORS INTERNET
        KILL_BACKGROUND_PROCESSES MANAGE_OWN_CALLS MODIFY_AUDIO_SETTINGS NFC NFC_PREFERRED_PAYMENT_INFO
        NFC_TRANSACTION_EVENT QUERY_ALL_PACKAGES READ_ASSIST_STRUCTURE_SCREEN_CONTENT READ_COLOR_ZONES
        READ_SYNC_SETTINGS READ_SYNC_STATS RECEIVE_BOOT_COMPLETED REORDER_TASKS
        REQUEST_COMPANION_PROFILE_GLASSES REQUEST_COMPANION_PROFILE_WATCH
        REQUEST_COMPANION_RUN_IN_BACKGROUND REQUEST_COMPANION_START_FOREGROUND_SERVICES_FROM_BACKGROUND
        REQUEST_COMPANION_USE_DATA_IN_BACKGROUND REQUEST_DELETE_PACKAGES
        REQUEST_IGNORE_BATTERY_OPTIMIZATIONS REQUEST_PASSWORD_COMPLEXITY RUN_USER_INITIATED_JOBS
        SET_WALLPAPER SET_WALLPAPER_HINTS TRANSMIT_IR UPDATE_PACKAGES_WITHOUT_USER_ACTION USE_BIOMETRIC
        USE_FINGERPRINT USE_FULL_SCREEN_INTENT USE_LOCATION_BUTTON USE_PINNED_WINDOWING_LAYER VIBRATE
        WAKE_LOCK WRITE_SYNC_SETTINGS com.android.alarm.permission.SET_ALARM
        com.android.launcher.permission.INSTALL_SHORTCUT
    """,
    'dangerous': """
        ACCEPT_HANDOVER ACCESS_BACKGROUND_LOCATION ACCESS_COARSE_LOCATION ACCESS_FINE_LOCATION
        ACCESS_LOCAL_NETWORK ACCESS_MEDIA_LOCATION ACTIVITY_RECOGNITION ANSWER_PHONE_CALLS
        BLUETOOTH_ADVERTISE BLUETOOTH_CONNECT BLUETOOTH_SCAN BODY_SENSORS BODY_SENSORS_BACKGROUND
        CALL_PHONE CAMERA GET_ACCOUNTS NEARBY_WIFI_DEVICES POST_NOTIFICATIONS PROCESS_OUTGOING_CALLS
        RANGING READ_CALENDAR READ_CALL_LOG READ_CONTACTS READ_MEDIA_AUDIO READ_MEDIA_IMAGES
        READ_MEDIA_VIDEO READ_MEDIA_VISUAL_USER_SELECTED READ_PHONE_NUMBERS READ_PHONE_STATE READ_SMS
        RECEIVE_MMS RECEIVE_SMS RECEIVE_WAP_PUSH RECORD_AUDIO SEND_SMS USE_SIP UWB_RANGING
        WRITE_CALENDAR WRITE_CALL_LOG WRITE_CONTACTS WRITE_EXTERNAL_STORAGE
        com.android.voicemail.permission.ADD_VOICEMAIL
    """,
    'signature': """
        BIND_ACCESSIBILITY_SERVICE BIND_APP_FUNCTION_SERVICE BIND_AUTOFILL_SERVICE
        BIND_CARRIER_MESSAGING_CLIENT_SERVICE BIND_CHOOSER_TARGET_SERVICE
        BIND_CONDITION_PROVIDER_SERVICE BIND_CONTENT_RESTRICTION_SERVICE BIND_CONTENT_SAFETY_SERVICE
        BIND_CREDENTIAL_PROVIDER_SERVICE BIND_DATA_MIGRATION_FOR_PRIVATECOMPUTE BIND_DEVICE_ADMIN
        BIND_DREAM_SERVICE BIND_INPUT_METHOD BIND_MIDI_DEVICE_SERVICE BIND_NFC_SERVICE
        BIND_NOTIFICATION_LISTENER_SERVICE BIND_PRINT_SERVICE BIND_QUICK_ACCESS_WALLET_SERVICE
        BIND_TEXT_SERVICE BIND_VOICE_INTERACTION BIND_VPN_SERVICE BIND_VR_LISTENER_SERVICE
        REQUEST_INSTALL_PACKAGES
    """,
    'signature|privileged': """
        BIND_CALL_REDIRECTION_SERVICE BIND_CARRIER_SERVICES BIND_INCALL_SERVICE BIND_REMOTEVIEWS
        BIND_SCREENING_SERVICE BIND_TELECOM_CONNECTION_SERVICE BIND_TV_AD_SERVICE BIND_TV_INPUT
        BIND_TV_INTERACTIVE_APP BIND_VISUAL_VOICEMAIL_SERVICE BIND_WALLPAPER CLEAR_APP_CACHE
        DELETE_CACHE_FILES GET_ACCOUNTS_PRIVILEGED GLOBAL_SEARCH PROVIDE_PRIVATE_COMPUTE_SERVICES
    """,
    'normal|instant': """
        FOREGROUND_SERVICE_CAMERA FOREGROUND_SERVICE_CONNECTED_DEVICE FOREGROUND_SERVICE_DATA_SYNC
        FOREGROUND_SERVICE_HEALTH FOREGROUND_SERVICE_LOCATION FOREGROUND_SERVICE_MEDIA_PLAYBACK
        FOREGROUND_SERVICE_MEDIA_PROCESSING FOREGROUND_SERVICE_MEDIA_PROJECTION
        FOREGROUND_SERVICE_MICROPHONE FOREGROUND_SERVICE_PHONE_CALL FOREGROUND_SERVICE_REMOTE_MESSAGING
        FOREGROUND_SERVICE_SYSTEM_EXEMPTED
    """,
    'signature|privileged|role': """
        PROVIDE_REMOTE_CREDENTIALS READ_HOME_TIME_ZONE com.android.voicemail.permission.READ_VOICEMAIL
        com.android.voicemail.permission.WRITE_VOICEMAIL
    """,
    'signature|appop': """
        MANAGE_ONGOING_CALLS SMS_FINANCIAL_TRANSACTIONS USE_ICC_AUTH_WITH_DEVICE_IDENTIFIER
    """,
    'internal|appop': """
        ACCESS_HID MANAGE_PERIPHERAL_CUSTOMIZATION
    """,
    'signature|appop|preinstalled': """
        MANAGE_EXTERNAL_STORAGE MANAGE_MEDIA
    """,
    'signature|installer': """
        START_VIEW_APP_FEATURES START_VIEW_PERMISSION_USAGE
    """,
    'signature|privileged|appop': """
        LOADER_USAGE_STATS SCHEDULE_EXACT_ALARM
    """,
    'signature|privileged|development': """
        BATTERY_STATS CHANGE_CONFIGURATION
    """,
    'internal': """
        BIND_PCC_EGRESS_SERVICE
    """,
    'internal|role|recents': """
        LOCK_APPS
    """,
    'normal|appops': """
        POST_PROMOTED_NOTIFICATIONS
    """,
    'normal|appop|instant': """
        FOREGROUND_SERVICE_SPECIAL_USE
    """,
    'role': """
        INSTALL_PACKAGES_AS_REGISTERED_APP_STORE
    """,
    'signature|development|instant|appop': """
        INSTANT_APP_FOREGROUND_SERVICE
    """,
    'signature|preinstalled|appop': """
        MANAGE_CONTACTS
    """,
    'signature|preinstalled|appop|pre23': """
        WRITE_SETTINGS
    """,
    'signature|preinstalled|knownSigner|role': """
        RECEIVE_SENSITIVE_NOTIFICATIONS
    """,
    'signature|preinstalled|role|appop': """
        MANAGE_ASSISTANT_AUDIO
    """,
    'signature|privileged|development|appop|retailDemo': """
        PACKAGE_USAGE_STATS
    """,
    'signature|privileged|module|role': """
        SUBSCRIBE_TO_KEYGUARD_LOCKED_STATE
    """,
    'signature|role': """
        REPOSITION_SELF_WINDOWS
    """,
    'signature|setup|appop|installer|pre23|development': """
        SYSTEM_ALERT_WINDOW
    """,
})

# Platform permissions the reference marks "Not for use by third-party applications"
# without giving a level: only the system holds them.
SYSTEM_ONLY_PERMISSIONS = frozenset(_names("""
    ACCESS_CHECKIN_PROPERTIES ACCOUNT_MANAGER BIND_APPWIDGET BLUETOOTH_PRIVILEGED
    BROADCAST_PACKAGE_REMOVED BROADCAST_SMS BROADCAST_WAP_PUSH CALL_PRIVILEGED CAPTURE_AUDIO_OUTPUT
    CHANGE_COMPONENT_ENABLED_STATE CONTROL_LOCATION_UPDATES DELETE_PACKAGES DIAGNOSTIC DUMP FACTORY_TEST
    INSTALL_LOCATION_PROVIDER INSTALL_PACKAGES LOCATION_HARDWARE MANAGE_WIFI_INTERFACES
    MANAGE_WIFI_NETWORK_SELECTION MASTER_CLEAR MEDIA_CONTENT_CONTROL MODIFY_PHONE_STATE
    MOUNT_FORMAT_FILESYSTEMS MOUNT_UNMOUNT_FILESYSTEMS OVERRIDE_MEDIA_SESSION_OWNER OVERRIDE_WIFI_CONFIG
    READ_DROPBOX_DATA READ_INPUT_STATE READ_LOGS READ_UPDATE_ENGINE_LOGS REBOOT
    REQUEST_COMPANION_PROFILE_APP_STREAMING REQUEST_COMPANION_PROFILE_AUTOMOTIVE_PROJECTION
    REQUEST_COMPANION_PROFILE_COMPUTER REQUEST_COMPANION_PROFILE_NEARBY_DEVICE_STREAMING
    REQUEST_OBSERVE_DEVICE_UUID_PRESENCE SEND_RESPOND_VIA_MESSAGE SET_ALWAYS_FINISH SET_ANIMATION_SCALE
    SET_BIOMETRIC_DIALOG_ADVANCED SET_DEBUG_APP SET_PROCESS_LIMIT SET_TIME SET_TIME_ZONE
    SIGNAL_PERSISTENT_PROCESSES STATUS_BAR UPDATE_DEVICE_STATS WRITE_APN_SETTINGS WRITE_GSERVICES
    WRITE_SECURE_SETTINGS
"""))

# Permissions of Google Play services that only it can hold.
OTHER_SYSTEM_PERMISSIONS = {
    'com.google.android.c2dm.permission.SEND': 'signature',
}

# Namespaces of permissions defined by the platform or by Google Play services.
SYSTEM_NAMESPACES = ('android.', 'com.android.', 'com.google.android.')

# How well a permission protects a component, weakest first:
#   none        no permission at all
#   normal      granted to any app that requests it
#   undeclared  a custom permission the app doesn't declare: another app can define it (squatting)
#   dangerous   granted to any app the user approves at runtime
#   appop       special access the user can grant to any app in Settings
#   unknown     the level couldn't be determined
#   signature   only apps signed with the same key, or the system, can hold it
PROTECTIONS = ('none', 'normal', 'undeclared', 'dangerous', 'appop', 'unknown', 'signature')

# android:protectionLevel values: base levels and the tokens that mean "held by the system".
_LEVEL_BASES = {0: 'normal', 1: 'dangerous', 2: 'signature', 3: 'signatureOrSystem', 4: 'internal'}
_SYSTEM_LEVEL_TOKENS = {'signature', 'signatureOrSystem', 'internal', 'role', 'privileged', 'system'}
_APPOP_FLAG = 0x40


def protection_of_level(level):
    """'normal', 'dangerous', 'appop', 'signature' or 'unknown' for an android:protectionLevel value.

    Accepts names ('signature|privileged') and numbers ('0x2'). A missing level is normal,
    the Android default.
    """
    if level is None or not level.strip():
        return 'normal'
    level = level.strip()
    if level[0].isdigit():
        try:
            value = int(level, 0)
        except ValueError:
            return 'unknown'
        base = _LEVEL_BASES.get(value & 0xf)
        tokens = {'appop'} if value & _APPOP_FLAG else set()
    else:
        tokens = {t.strip() for t in level.split('|')}
        base = level.split('|')[0].strip()
    if base == 'normal':
        return 'normal'
    if base == 'dangerous':
        return 'dangerous'
    if base in _SYSTEM_LEVEL_TOKENS:
        return 'appop' if tokens & {'appop', 'appops'} else 'signature'
    return 'unknown'


def permission_info(name, declared=None, trees=()):
    """Where a permission is defined and how well it protects a component.

    declared maps the permissions the app declares to their android:protectionLevel; trees are
    the names of its <permission-tree> elements. Returns a dict with origin ('app', 'system' or
    'undeclared'), protectionLevel (as written, or None when unknown) and protection (see PROTECTIONS).
    """
    declared = declared or {}
    if name in declared:
        level = declared[name]
        return {"origin": "app", "protectionLevel": level or "normal", "protection": protection_of_level(level)}
    if any(name.startswith(tree + '.') for tree in trees):
        return {"origin": "app", "protectionLevel": None, "protection": "unknown"}

    level = SYSTEM_PERMISSION_LEVELS.get(name) or OTHER_SYSTEM_PERMISSIONS.get(name)
    if level is None and name in DANGEROUS_PERMISSIONS:
        level = 'dangerous'
    if level is None and (name in SYSTEM_ONLY_PERMISSIONS or name.startswith('android.permission.BIND_')):
        level = 'signature'    # BIND_* permissions let only the system bind to a service
    if level is not None:
        return {"origin": "system", "protectionLevel": level, "protection": protection_of_level(level)}
    if name.startswith(SYSTEM_NAMESPACES):
        return {"origin": "system", "protectionLevel": None, "protection": "unknown"}
    return {"origin": "undeclared", "protectionLevel": None, "protection": "undeclared"}


# Class name prefixes of common third-party SDKs and support libraries. Their components are
# hidden unless --include-sdk is given, so that the app's own attack surface stands out.
SDK_PREFIXES = (
    'androidx.', 'android.support.',
    'com.google.android.gms.', 'com.google.firebase.', 'com.google.android.play.core.',
    'com.google.android.datatransport.', 'com.google.android.libraries.', 'com.google.mlkit.',
    'com.android.billingclient.',
    'com.facebook.', 'com.appsflyer.', 'com.adjust.sdk.', 'io.branch.', 'com.onesignal.',
    'com.braze.', 'com.appboy.', 'com.clevertap.', 'com.mixpanel.', 'com.amplitude.', 'com.segment.',
    'io.sentry.', 'com.crashlytics.', 'io.fabric.', 'com.instabug.', 'com.microsoft.appcenter.',
    'com.huawei.hms.', 'com.applovin.', 'com.unity3d.', 'com.ironsource.',
    'com.yalantis.ucrop.', 'com.journeyapps.barcodescanner.', 'leakcanary.', 'com.squareup.leakcanary.',
)

# Component tag -> how to trigger it and how to show it.
COMPONENTS = {
    'activity':       {'cmd': 'am start -n',        'color': 'green',   'label': 'ACTIVITY'},
    'activity-alias': {'cmd': 'am start -n',        'color': 'green',   'label': 'ACTIVITY-ALIAS'},
    'receiver':       {'cmd': 'am broadcast -n',     'color': 'magenta', 'label': 'RECEIVER'},
    'service':        {'cmd': 'am startservice -n',  'color': 'blue',    'label': 'SERVICE'},
    'provider':       {'cmd': 'content query --uri', 'color': 'red',     'label': 'PROVIDER'},
}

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
# Findings: rules and severities
# --------------------------------------------------------------------------

SEVERITIES = ('critical', 'warn', 'info')
SEVERITY_STYLE = {'critical': 'red', 'warn': 'yellow', 'info': 'blue'}

# rule id -> (severity, title, description). The ids appear in the JSON, SARIF and Markdown reports.
RULES = {
    'debuggable': ('critical', "App is debuggable",
                   'android:debuggable="true" lets anyone with ADB access debug the app, read its data and run code in its process.'),
    'allow-backup': ('critical', "App data can be backed up",
                     'android:allowBackup="true" lets "adb backup" copy the app\'s private data.'),
    'shared-user-id': ('warn', "App shares a user ID",
                       "android:sharedUserId makes the app share a Linux user ID, and so its data, with other apps signed with the same key."),
    'cleartext-traffic': ('warn', "Cleartext traffic allowed",
                          'android:usesCleartextTraffic="true" permits unencrypted HTTP traffic, open to man-in-the-middle attacks.'),
    'test-only': ('info', "Test-only APK", 'android:testOnly="true" marks a test or debug build.'),
    'network-security-config': ('info', "Custom network security config",
                                "Review the network security policy: trusted CAs, cleartext domains and certificate pinning."),
    'exported-without-permission': ('critical', "Exported component without permission",
                                    "Any app on the device can reach this component."),
    'normal-permission': ('critical', "Component protected by a normal permission",
                          "A normal-level permission is granted to any app that requests it, so it doesn't restrict access."),
    'undeclared-permission': ('warn', "Component protected by an undeclared permission",
                              "The app doesn't declare the permission. An app installed earlier can declare it and "
                              "grant it to itself (permission squatting)."),
    'dangerous-permission': ('warn', "Component protected by a dangerous permission",
                             "Any app the user grants the permission to can reach the component."),
    'special-access-permission': ('warn', "Component protected by a special-access permission",
                                  "Any app the user allows in Settings can reach the component."),
    'unknown-permission-level': ('warn', "Component protected by a permission of unknown level",
                                 "The permission's protection level couldn't be determined: check whether other apps can hold it."),
    'signature-permission': ('info', "Component protected by a signature permission",
                             "Only apps signed with the same key can reach the component."),
    'system-permission': ('info', "Component protected by a system permission",
                          "Only the system can hold the permission, so third-party apps can't reach the component."),
    'launcher-activity': ('info', "Launcher activity",
                          "Exported on purpose so the launcher can start it."),
}

# Application flags worth reporting: (flag, rule id, test of its value, note).
FLAG_RULES = (
    ("debuggable", "debuggable", lambda v: v is True, "Potential data extraction and RCE."),
    ("allowBackup", "allow-backup", lambda v: v is True, "Potential data theft via 'adb backup {package}'."),
    ("sharedUserId", "shared-user-id", bool,
     "Shares UID with other apps — check companion packages for privilege escalation."),
    ("usesCleartextTraffic", "cleartext-traffic", lambda v: v is True, "App permits cleartext HTTP traffic (MITM risk)."),
    ("testOnly", "test-only", lambda v: v is True, "Test/Debug APK."),
    ("networkSecurityConfig", "network-security-config", bool, "Review custom network security policy."),
)

# What any app could do with each exported component type.
COMPONENT_VERBS = {
    'activity': 'start it', 'activity-alias': 'start it',
    'service': 'start or bind to it', 'receiver': 'send it broadcasts',
}

# Protections under which any app can reach a component (used by --only-unprotected).
UNPROTECTED = ('none', 'normal')

ACTION_MAIN = 'android.intent.action.MAIN'
LAUNCHER_CATEGORIES = {'android.intent.category.LAUNCHER', 'android.intent.category.LEANBACK_LAUNCHER'}

SCHEMA_VERSION = 2


def _severity_rank(item):
    return SEVERITIES.index(item["severity"])


def _at_least(severity, threshold):
    """True if severity is threshold or more severe."""
    return SEVERITIES.index(severity) <= SEVERITIES.index(threshold)


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

def _bool(value):
    """'true' and 'false' become booleans; anything else (such as a resource reference) is kept."""
    return {'true': True, 'false': False}.get(value, value)


def _app_flags(root, app_tag):
    flags = {}
    shared_user_id = root.get(f"{ANDROID_NS}sharedUserId")
    if shared_user_id:
        flags["sharedUserId"] = shared_user_id
    if app_tag is not None:
        for key in ("debuggable", "allowBackup", "testOnly", "usesCleartextTraffic"):
            val = get_attr(app_tag, key)
            if val is not None:
                flags[key] = _bool(val)
        config = get_attr(app_tag, "networkSecurityConfig")
        if config is not None:
            flags["networkSecurityConfig"] = config
    return flags


def _flag_findings(flags, package_name, root_line, app_line):
    findings = []
    for flag, rule_id, applies, note in FLAG_RULES:
        value = flags.get(flag)
        if value is None or not applies(value):
            continue
        findings.append({
            "rule_id": rule_id,
            "severity": RULES[rule_id][0],
            "message": note.format(package=package_name),
            "flag": flag,
            "value": value,
            "line": root_line if flag == "sharedUserId" else app_line,
        })
    return findings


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


def _declared_permissions(root, lines):
    """The app's <permission> and <permission-tree> elements.

    Returns ({name: android:protectionLevel or None}, [tree names], list for the JSON).
    """
    levels, trees, listing = {}, [], []
    for tag in root:
        name = get_attr(tag, 'name')
        if not name:
            continue
        if tag.tag == 'permission' and name not in levels:
            level = get_attr(tag, 'protectionLevel')
            levels[name] = level
            listing.append({
                "name": name,
                "protectionLevel": level or "normal",
                "protection": protection_of_level(level),
                "line": lines.get(tag),
            })
        elif tag.tag == 'permission-tree':
            trees.append(name)
    return levels, trees, listing


def _permission_lookup(declared, trees):
    cache = {}

    def info(name):
        if name not in cache:
            cache[name] = permission_info(name, declared, trees)
        return cache[name]
    return info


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
        "grantUriPermissions": _bool(grant_uri),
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


def _launcher_kind(node):
    """(is a launcher activity, has nothing but launcher-style MAIN intent filters)."""
    launcher, only_main = False, True
    for intent in node.findall('intent-filter'):
        actions = {get_attr(a, 'name') for a in intent.findall('action')}
        categories = {get_attr(c, 'name') for c in intent.findall('category')}
        if ACTION_MAIN in actions and categories & LAUNCHER_CATEGORIES:
            launcher = True
        if actions != {ACTION_MAIN} or intent.find('data') is not None:
            only_main = False
    return launcher, launcher and only_main


def _assess(entry, info, launcher_only):
    """Severity, protection, rule id and message for an exported component."""
    comp_type = entry["type"]
    if comp_type == 'provider':
        sides = {'read': entry.get("readPermission"), 'write': entry.get("writePermission")}
    else:
        sides = {None: entry.get("permission")}
    protections = {side: info(p)["protection"] if p else 'none' for side, p in sides.items()}
    weakest = min(protections.values(), key=PROTECTIONS.index)
    weak_sides = [side for side, p in protections.items() if p == weakest]
    verb = " and ".join(weak_sides) + " it" if comp_type == 'provider' else COMPONENT_VERBS[comp_type]
    permission = sides[weak_sides[0]]

    if weakest == 'none':
        if launcher_only:
            rule_id, message = 'launcher-activity', "Launcher activity: exported on purpose so the launcher can start it."
        else:
            which = f"{weak_sides[0]} permission" if len(weak_sides) == 1 and weak_sides[0] else "permission"
            label = COMPONENTS[comp_type]['label'].lower()
            rule_id, message = 'exported-without-permission', f"Exported {label} with no {which}: any app can {verb}."
    elif weakest == 'normal':
        rule_id = 'normal-permission'
        message = f"Protected by {permission}, a normal-level permission: any app that requests it can {verb}."
    elif weakest == 'undeclared':
        rule_id = 'undeclared-permission'
        message = (f"Protected by {permission}, which the app doesn't declare: another app can declare it "
                   f"first and grant it to itself (permission squatting).")
    elif weakest == 'dangerous':
        rule_id = 'dangerous-permission'
        message = f"Protected by {permission}, a dangerous permission: any app the user grants it to can {verb}."
    elif weakest == 'appop':
        rule_id = 'special-access-permission'
        message = f"Protected by {permission}, a special-access permission: any app the user allows in Settings can {verb}."
    elif weakest == 'unknown':
        rule_id = 'unknown-permission-level'
        message = f"Protected by {permission}, whose protection level is unknown: check whether other apps can hold it."
    elif info(permission)["origin"] == 'system':
        rule_id = 'system-permission'
        message = f"Protected by {permission}, which only the system can hold."
    else:
        rule_id = 'signature-permission'
        message = f"Protected by {permission}, a signature permission: only apps signed with the same key can {verb}."
    return {"severity": RULES[rule_id][0], "protection": weakest, "rule_id": rule_id, "message": message}


def is_sdk_component(name, package_name, prefixes=SDK_PREFIXES):
    """True for a component of a common SDK (see SDK_PREFIXES) that isn't in the app's own package."""
    return name.startswith(tuple(prefixes)) and not name.startswith(package_name + '.')


def _attack_surface(app_tag, package_name, sdk, lines, info):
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

            launcher, launcher_only = (_launcher_kind(node) if comp_type in ('activity', 'activity-alias')
                                       else (False, False))
            fields = {"exported_reason": reason, **_assess(entry, info, launcher_only),
                      "sdk": is_sdk_component(full_name, package_name)}
            if comp_type in ('activity', 'activity-alias'):
                fields["launcher"] = launcher
            fields["line"] = lines.get(node)
            surface.append(_insert_after(entry, "name", fields))
    return surface


def _insert_after(entry, key, fields):
    """Insert fields right after key so the JSON reads in a natural order."""
    out = {}
    for k, value in entry.items():
        out[k] = value
        if k == key:
            out.update(fields)
    return out


def _expand_types(types):
    wanted = set(types or ())
    if 'activity' in wanted:
        wanted.add('activity-alias')
    return wanted


def _filter_surface(surface, types=None, only_unprotected=False, exclude_prefixes=(), include_sdk=False):
    """Apply the filters; returns (kept components, {reason: number hidden})."""
    wanted = _expand_types(types)
    exclude_prefixes = tuple(exclude_prefixes or ())
    kept, hidden = [], {}
    for entry in surface:
        if not include_sdk and entry["sdk"]:
            reason = "sdk"
        elif exclude_prefixes and entry["name"].startswith(exclude_prefixes):
            reason = "prefix"
        elif wanted and entry["type"] not in wanted:
            reason = "type"
        elif only_unprotected and entry["protection"] not in UNPROTECTED:
            reason = "protected"
        else:
            kept.append(entry)
            continue
        hidden[reason] = hidden.get(reason, 0) + 1
    return kept, hidden


def _component_finding(entry):
    return {
        "rule_id": entry["rule_id"],
        "severity": entry["severity"],
        "message": entry["message"],
        "component": entry["name"],
        "type": entry["type"],
        "line": entry["line"],
    }


def _used_permissions(surface, info):
    """The permissions guarding the exported components, with where they come from."""
    used = {}
    for entry in surface:
        names = [entry.get("permission")]
        if entry["type"] == 'provider':
            names += [entry.get("readPermission"), entry.get("writePermission")]
            names += [pp.get(side) for pp in entry.get("path_permissions", [])
                      for side in ("readPermission", "writePermission")]
        for name in _dedupe(n for n in names if n):
            item = used.setdefault(name, {"name": name, **info(name), "components": []})
            item["components"].append(entry["name"])
    return list(used.values())


def _providers_with_unknown_export(app_tag, sdk):
    """Providers without android:exported whose default can't be decided (SDK levels unknown)."""
    if app_tag is None or _effective_target_sdk(sdk) is not None:
        return 0
    return sum(1 for node in app_tag.findall('provider')
               if get_attr(node, 'exported') is None and get_attr(node, 'enabled') != 'false')


def _qname(name):
    """expat's 'uri}local' -> ElementTree's '{uri}local'."""
    return '{' + name if '}' in name else name


def _parse(manifest_path):
    """Parse the manifest; returns (root element, {element: line number})."""
    try:
        data = Path(manifest_path).read_bytes()
    except FileNotFoundError:
        raise ManifestError(f"File not found: {manifest_path}") from None
    except IsADirectoryError:
        raise ManifestError(f"Expected a file, got a directory: {manifest_path}") from None
    except OSError as e:
        raise ManifestError(f"Can't read {manifest_path}: {e.strerror or e}") from None

    builder, lines = ET.TreeBuilder(), {}
    parser = expat.ParserCreate(namespace_separator='}')
    parser.buffer_text = True

    def start(tag, attrs):
        element = builder.start(_qname(tag), {_qname(k): v for k, v in attrs.items()})
        lines[element] = parser.CurrentLineNumber

    parser.StartElementHandler = start
    parser.EndElementHandler = lambda tag: builder.end(_qname(tag))
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(data, True)
    except expat.ExpatError:
        raise ManifestError("Not a valid XML file. Did you decompile it with APKtool/Jadx?") from None
    return builder.close(), lines


def analyze(manifest_path, min_sdk=None, target_sdk=None, *, types=None, only_unprotected=False,
            exclude_prefixes=(), include_sdk=False):
    """Parse a decoded AndroidManifest.xml and return the findings.

    min_sdk and target_sdk override the SDK levels found in the manifest or apktool.yml.
    The other arguments filter the attack surface as the command-line options of the same
    names do; components of common SDKs are left out unless include_sdk is true.
    Raises ManifestError if the file can't be read or parsed.
    """
    root, lines = _parse(manifest_path)
    package_name = root.get('package') or "unknown.package"
    app_tag = root.find('application')
    sdk = read_sdk_levels(root, manifest_path, min_sdk, target_sdk)
    dangerous, special, max_sdk = _requested_permissions(root)
    declared, trees, declared_list = _declared_permissions(root, lines)
    info = _permission_lookup(declared, trees)

    surface = _attack_surface(app_tag, package_name, sdk, lines, info)
    surface, hidden = _filter_surface(surface, types, only_unprotected, exclude_prefixes, include_sdk)
    surface.sort(key=_severity_rank)

    flags = _app_flags(root, app_tag)
    app_line = lines.get(app_tag) if app_tag is not None else None
    findings = _flag_findings(flags, package_name, lines.get(root), app_line)
    findings += [_component_finding(e) for e in surface]
    findings.sort(key=_severity_rank)

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "AndroidManifestExplorer", "version": __version__},
        "package": package_name,
        "sdk": sdk,
        "app_flags": flags,
        "dangerous_permissions": dangerous,
        "special_permissions": special,
        "permission_max_sdk": max_sdk,
        "permissions": {"declared": declared_list, "used": _used_permissions(surface, info)},
        "summary": {
            "components": len(surface),
            **{s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
            "hidden": hidden,
        },
        "findings": findings,
        "attack_surface": surface,
        "_manifest_path": str(manifest_path),
        "_providers_unknown_export": _providers_with_unknown_export(app_tag, sdk),
    }


# --------------------------------------------------------------------------
# Reports: JSON, SARIF, Markdown, HTML
# --------------------------------------------------------------------------

REPORT_FORMATS = ('json', 'sarif', 'md', 'html')
_FORMAT_BY_EXTENSION = {'.json': 'json', '.sarif': 'sarif', '.md': 'md', '.markdown': 'md',
                        '.html': 'html', '.htm': 'html'}
PROJECT_URL = "https://github.com/mateofumis/AndroidManifestExplorer"


def format_for_path(path):
    """The report format a file name asks for: by extension, JSON otherwise."""
    if not path or path == '-':
        return 'json'
    return _FORMAT_BY_EXTENSION.get(Path(path).suffix.lower(), 'json')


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


_SARIF_LEVELS = {'critical': 'error', 'warn': 'warning', 'info': 'note'}
# GitHub code scanning ranks security results by this score: 9.0+ critical, 4.0+ medium, below low.
_SECURITY_SEVERITY = {'critical': '9.0', 'warn': '5.0', 'info': '2.0'}


def _artifact_uri(manifest_path):
    path = Path(manifest_path)
    return path.as_uri() if path.is_absolute() else path.as_posix()


def to_sarif(result):
    """The findings as a SARIF 2.1.0 log, for GitHub code scanning and other SARIF viewers."""
    rule_ids = list(RULES)
    rules = []
    for rule_id in rule_ids:
        severity, title, description = RULES[rule_id]
        rules.append({
            "id": rule_id,
            "name": "".join(word.capitalize() for word in rule_id.split('-')),
            "shortDescription": {"text": title},
            "fullDescription": {"text": description},
            "helpUri": PROJECT_URL,
            "defaultConfiguration": {"level": _SARIF_LEVELS[severity]},
            "properties": {"tags": ["security", "android"], "security-severity": _SECURITY_SEVERITY[severity]},
        })

    uri = _artifact_uri(result.get("_manifest_path") or "AndroidManifest.xml")
    results = []
    for finding in result["findings"]:
        if "flag" in finding:
            message = f"{finding['flag']}={_flag_text(finding['value'])}: {finding['message']}"
        else:
            message = finding["message"]
        location = {"physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": finding.get("line") or 1},
        }}
        if finding.get("component"):
            location["logicalLocations"] = [{"fullyQualifiedName": finding["component"], "kind": "type"}]
        results.append({
            "ruleId": finding["rule_id"],
            "ruleIndex": rule_ids.index(finding["rule_id"]),
            "level": _SARIF_LEVELS[finding["severity"]],
            "message": {"text": message},
            "locations": [location],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AndroidManifestExplorer",
                "version": __version__,
                "informationUri": PROJECT_URL,
                "rules": rules,
            }},
            "results": results,
        }],
    }


def _md(text):
    """Text for a Markdown table cell."""
    return str(text).replace('|', '\\|').replace('\n', ' ')


def _sdk_plain(sdk):
    if sdk.get("minSdkVersion") is None and sdk.get("targetSdkVersion") is None:
        return "unknown"
    def show(value):
        return value if value is not None else '?'
    return (f"minSdk {show(sdk.get('minSdkVersion'))} · targetSdk {show(sdk.get('targetSdkVersion'))}"
            f" ({sdk.get('source')})")


def to_markdown(result):
    """The findings as a Markdown report."""
    summary = result["summary"]
    out = [
        f"# AndroidManifestExplorer report: `{result['package']}`",
        "",
        f"- **Manifest:** `{result.get('_manifest_path', '')}`",
        f"- **SDK:** {_sdk_plain(result.get('sdk') or {})}",
        f"- **Tool:** AndroidManifestExplorer {__version__}",
        "",
        f"**{summary['components']}** exported component(s) · findings: **{summary['critical']}** critical · "
        f"**{summary['warn']}** warn · **{summary['info']}** info",
    ]
    hidden_note = _hidden_note(summary.get("hidden") or {})
    if hidden_note:
        out += ["", f"_{hidden_note}_"]

    out += ["", "## Findings", ""]
    if result["findings"]:
        out += ["| Severity | Rule | Where | Line | Message |", "|---|---|---|---|---|"]
        for f in result["findings"]:
            where = f"`{f['component']}`" if f.get("component") else f"`{f['flag']}={_flag_text(f['value'])}`"
            out.append(f"| {f['severity'].upper()} | {f['rule_id']} | {_md(where)} | {f.get('line') or ''} | {_md(f['message'])} |")
    else:
        out.append("No findings.")

    requested = [(p, DANGEROUS_PERMISSIONS) for p in result["dangerous_permissions"]]
    requested += [(p, SPECIAL_PERMISSIONS) for p in result.get("special_permissions") or []]
    if requested:
        out += ["", "## Requested permissions", "", "| Permission | Description |", "|---|---|"]
        max_sdk = result.get("permission_max_sdk") or {}
        for p, table in requested:
            note = f" (only up to SDK {max_sdk[p]})" if p in max_sdk else ""
            out.append(f"| `{p}` | {_md(table.get(p, ''))}{note} |")

    rows = _custom_permission_rows(result)
    if rows:
        out += ["", "## Custom permissions", "", "| Permission | Protection level | Protects | Note |", "|---|---|---|---|"]
        for name, level, protection, count in rows:
            out.append(f"| `{name}` | {_md(level)} | {count} | {_md(PROTECTION_NOTES[protection][1])} |")

    out += ["", "## Attack surface"]
    for entry in result["attack_surface"]:
        out += ["", f"### {entry['severity'].upper()} · {COMPONENTS[entry['type']]['label']} `{entry['name']}`", ""]
        out.append(f"- **Risk:** {entry['message']}")
        out.append(f"- **Exported:** {entry['exported_reason']}")
        if entry["type"] == 'provider':
            out.append(f"- **Read permission:** {_md_perm(entry.get('readPermission'))}")
            out.append(f"- **Write permission:** {_md_perm(entry.get('writePermission'))}")
            if entry.get("grantUriPermissions") is True:
                out.append("- **grantUriPermissions:** true")
            for pp in entry.get("path_permissions", []):
                out.append(f"- **path-permission** `{pp['path']}`: read {_md_perm(pp['readPermission'])}, "
                           f"write {_md_perm(pp['writePermission'])}")
            commands = [c for cmds in entry.get("commands", [])
                        for c in (cmds["adb_command"], cmds["sqli_test"], cmds["lfi_test"])]
        else:
            out.append(f"- **Permission:** {_md_perm(entry.get('permission'))}")
            commands = [entry["adb_command"]] + [dl["attack_command"] for dl in entry.get("deep_links", [])]
            for dl in entry.get("deep_links", []):
                if dl.get("uri"):
                    out.append(f"- **Deep link:** `{dl['uri']}`")
        if commands:
            out += ["", "```bash", *commands, "```"]
    if not result["attack_surface"]:
        out += ["", "No exported components found."]
    return "\n".join(out) + "\n"


def _md_perm(permission):
    return f"`{permission}`" if permission else "**none**"


_HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>@@TITLE@@</title>
<style>
{stylesheet}
body {{
    color: {foreground};
    background-color: {background};
    margin: 0;
    padding: 1.5rem;
}}
pre {{
    margin: 0;
    font-family: Menlo, 'DejaVu Sans Mono', Consolas, 'Courier New', monospace;
    font-size: 13px;
    line-height: 1.35;
}}
</style>
</head>
<body>
<pre><code>{code}</code></pre>
</body>
</html>
"""


def to_html(result, width=140):
    """The terminal report as a standalone HTML page."""
    from rich.terminal_theme import MONOKAI
    recorder = Console(record=True, width=width, file=io.StringIO(), highlight=False,
                       color_system="truecolor", force_terminal=True)
    render(result, recorder)
    page = recorder.export_html(theme=MONOKAI, code_format=_HTML_PAGE, inline_styles=True)
    return page.replace("@@TITLE@@", html.escape(f"AndroidManifestExplorer: {result['package']}"))


def format_report(result, fmt):
    """The report as text in one of REPORT_FORMATS."""
    if fmt == 'json':
        return json.dumps(to_json(result), indent=2) + "\n"
    if fmt == 'sarif':
        return json.dumps(to_sarif(result), indent=2) + "\n"
    if fmt == 'md':
        return to_markdown(result)
    if fmt == 'html':
        return to_html(result)
    raise ValueError(f"Unknown report format: {fmt}")


def write_report(result, output_path, fmt=None):
    """Write the report to output_path ('-' for stdout), in fmt or the format its extension asks for."""
    text = format_report(result, fmt or format_for_path(output_path))
    if output_path == '-':
        sys.stdout.write(text)
        sys.stdout.flush()
    else:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(text)


# --------------------------------------------------------------------------
# Terminal rendering
# --------------------------------------------------------------------------

# Protection -> (style, what it means), shown next to a permission.
PROTECTION_NOTES = {
    'normal':     ('red',    "any app can request it"),
    'undeclared': ('yellow', "another app can define it first (permission squatting)"),
    'dangerous':  ('yellow', "any app the user grants it to"),
    'appop':      ('yellow', "any app the user allows in Settings"),
    'unknown':    ('dim',    "level unknown: check if custom/weak"),
    'signature':  ('green',  "only apps signed with the same key"),
}


def _flag_text(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return str(value)


def _sdk_summary(sdk):
    if sdk.get("minSdkVersion") is None and sdk.get("targetSdkVersion") is None:
        return "[dim]unknown (no <uses-sdk> or apktool.yml found)[/dim]"
    parts = []
    for label, key in (("minSdk", "minSdkVersion"), ("targetSdk", "targetSdkVersion")):
        value = sdk.get(key)
        parts.append(f"{label} [cyan]{value if value is not None else '?'}[/cyan]")
    return " · ".join(parts) + f"  [dim]({escape(sdk.get('source') or '')})[/dim]"


def _severity_badge(severity):
    color = SEVERITY_STYLE[severity]
    return f"[bold {color}]{severity.upper()}[/bold {color}]"


def _hidden_note(hidden):
    parts = []
    if hidden.get("sdk"):
        parts.append(f"{hidden['sdk']} component(s) of common SDKs hidden (--include-sdk shows them)")
    others = sum(n for reason, n in hidden.items() if reason != "sdk")
    if others:
        parts.append(f"{others} component(s) hidden by --type, --only-unprotected or --exclude-prefix")
    return "; ".join(parts)


def _render_flags(console, result):
    rows = [f for f in result.get("findings", []) if "flag" in f]
    if not rows:
        return
    console.print(Rule("[bold cyan]App Flags[/bold cyan]", style="cyan"))
    table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold white",
                  padding=(0, 1), expand=False)
    table.add_column("Severity", style="bold", min_width=8)
    table.add_column("Flag", style="bold white", min_width=24)
    table.add_column("Value", min_width=8)
    table.add_column("Note")
    for f in rows:
        color = SEVERITY_STYLE[f["severity"]]
        table.add_row(
            _severity_badge(f["severity"]),
            f["flag"],
            f"[{color}]{escape(_flag_text(f['value']))}[/{color}]",
            escape(f["message"]),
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


def _custom_permission_rows(result):
    """(name, protection level, protection, components protected) for the app's own permissions
    and for undeclared custom permissions guarding its components."""
    perms = result.get("permissions") or {}
    used = {p["name"]: p for p in perms.get("used", [])}
    rows = []
    for d in perms.get("declared", []):
        count = len(used[d["name"]]["components"]) if d["name"] in used else 0
        rows.append((d["name"], d["protectionLevel"], d["protection"], count))
    for u in used.values():
        if u["origin"] == "undeclared":
            rows.append((u["name"], "not declared", "undeclared", len(u["components"])))
    return rows


def _render_custom_permissions(console, result):
    rows = _custom_permission_rows(result)
    if not rows:
        return
    console.print(Rule("[bold yellow]Custom Permissions[/bold yellow]", style="yellow"))
    table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold white",
                  padding=(0, 1), expand=False)
    table.add_column("Permission", style="yellow")
    table.add_column("Protection level")
    table.add_column("Protects", justify="right")
    table.add_column("Note")
    for name, level, protection, count in rows:
        color, note = PROTECTION_NOTES[protection]
        table.add_row(name, f"[{color}]{escape(level)}[/{color}]",
                      str(count) if count else "[dim]0[/dim]", f"[{color}]{escape(note)}[/{color}]")
    console.print(table)


def _permission_note(info):
    """(style, text) describing where a permission comes from and who can hold it."""
    protection, origin, level = info["protection"], info["origin"], info["protectionLevel"]
    color, note = PROTECTION_NOTES[protection]
    if origin == 'undeclared':
        return color, "(not declared by the app)"
    if protection == 'signature' and origin == 'system':
        note = "only the system can hold it"
    if origin == 'app':
        where = f"declared by the app, {level}" if level else "declared through <permission-tree>"
    else:
        where = f"system, {level}" if level else "system permission"
    return color, f"({where}: {note})"


def _append_permission(lines, permission, inherited, infos):
    lines.append(permission, style="yellow")
    if inherited:
        lines.append("  (from <application>)", style="dim")
    info = infos.get(permission)
    if info:
        color, note = _permission_note(info)
        lines.append("  " + note + "\n", style=color)
    else:
        lines.append("  (check if custom/weak)\n", style="dim")


def _append_default_warning(lines, deep_link):
    if deep_link.get("has_default_category") is False:
        lines.append("      ! no DEFAULT category: implicit intents (e.g. from a browser) can't reach it; "
                     "the command below names the component\n", style="yellow")


def _component_panel(entry, infos=None):
    """Rich panel for one exported component."""
    infos = infos or {}
    comp_type = entry["type"]
    info = COMPONENTS[comp_type]
    color, label = info['color'], info['label']
    lines = Text()

    severity = entry.get("severity")
    if severity:
        lines.append("  Risk        : ", style="dim")
        lines.append(entry.get("message", "") + "\n", style=SEVERITY_STYLE[severity])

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
                _append_permission(lines, value, inherited and value == entry.get("permission"), infos)
            else:
                lines.append("NONE  ", style="bold red")
                lines.append(f"(any app can {verb})\n", style="red")
    else:
        lines.append("  Permission  : ", style="dim")
        permission = entry.get("permission")
        if permission:
            _append_permission(lines, permission, inherited, infos)
        elif entry.get("rule_id") == 'launcher-activity':
            lines.append("NONE  ", style="bold")
            lines.append("(launcher activity)\n", style="dim")
        else:
            lines.append("NONE  ", style="bold red")
            lines.append("(High Risk)\n", style="red")

    if comp_type == 'provider':
        if entry.get("grantUriPermissions") is True:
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

    title = f"[bold {color}][{label}][/bold {color}]  [white]{escape(entry['name'])}[/white]"
    if severity:
        title = f"{_severity_badge(severity)}  {title}"
    tags = []
    if entry.get("rule_id") == 'system-permission':
        tags.append("system-protected")
    if entry.get("launcher"):
        tags.append("launcher")
    if entry.get("sdk"):
        tags.append("SDK")
    if tags:
        title += f"  [dim]{' · '.join(tags)}[/dim]"
    return Panel(lines, title=title, border_style=color, padding=(0, 1), expand=True)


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
    _render_custom_permissions(console, result)

    console.print(Rule("[bold green]Attack Surface[/bold green]", style="green"))
    console.print()
    infos = {p["name"]: p for p in (result.get("permissions") or {}).get("used", [])}
    for entry in result["attack_surface"]:
        console.print(_component_panel(entry, infos))
    if not result["attack_surface"]:
        console.print("  [dim]No exported components found.[/dim]\n")
    summary = result.get("summary") or {}
    hidden_note = _hidden_note(summary.get("hidden") or {})
    if hidden_note:
        console.print(f"  [dim]{escape(hidden_note)}.[/dim]")

    console.print()
    summary_parts = [f"[bold]{len(result['attack_surface'])}[/bold] component(s) found"]
    if summary:
        summary_parts.append("findings: " + " · ".join(f"[bold {SEVERITY_STYLE[s]}]{summary.get(s, 0)}[/bold {SEVERITY_STYLE[s]}] {s}"
                                        for s in SEVERITIES))
    summary_parts.append(f"[bold]{len(result['dangerous_permissions'])}[/bold] dangerous permission(s)")
    if result.get("special_permissions"):
        summary_parts.append(f"[bold]{len(result['special_permissions'])}[/bold] special permission(s)")
    if output_path:
        summary_parts.append(f"output → [cyan]{escape(str(output_path))}[/cyan]")
    console.print(Rule(f"[dim]{' · '.join(summary_parts)}[/dim]", style="dim"))


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

COMPONENT_TYPES = ('activity', 'activity-alias', 'service', 'receiver', 'provider')
EXIT_FINDINGS = 3


def analyze_manifest(manifest_path, output_path=None, console=None, min_sdk=None, target_sdk=None, **filters):
    """Analyze a manifest, print the findings and optionally save the report.

    The report format follows output_path's extension (.json, .sarif, .md, .html), JSON otherwise.
    filters are the keyword arguments of analyze(). Returns the result of analyze().
    Raises ManifestError if the manifest can't be read.
    """
    out = console if console is not None else globals()['console']
    result = analyze(manifest_path, min_sdk=min_sdk, target_sdk=target_sdk, **filters)
    render(result, out, output_path)
    if output_path:
        write_report(result, output_path)
    return result


def _type_list(value):
    types = [t.strip() for t in value.split(',') if t.strip()]
    unknown = [t for t in types if t not in COMPONENT_TYPES]
    if unknown or not types:
        raise argparse.ArgumentTypeError(
            f"unknown component type {', '.join(unknown) or repr(value)} (choose from {', '.join(COMPONENT_TYPES)})")
    return types


def build_parser():
    parser = argparse.ArgumentParser(prog='AndroidManifestExplorer',
                                     description='AndroidManifestExplorer - Mobile Security Tool')
    parser.add_argument('-f', '--file', required=True, help='Path to AndroidManifest.xml (Decompiled with APKtool/Jadx)')
    parser.add_argument('-V', '--version', action='version', version=f'%(prog)s {__version__}')

    report = parser.add_argument_group('reports')
    report.add_argument('-o', '--output', metavar='FILE',
                        help="Save the report to FILE, or '-' for stdout. The format follows --format, "
                             "else the extension (.json, .sarif, .md, .html), else JSON")
    report.add_argument('--format', choices=REPORT_FORMATS,
                        help='Report format. Without -o the report is written to stdout instead of the terminal view')
    report.add_argument('-q', '--quiet', action='store_true', help="Don't print the terminal view")
    report.add_argument('--no-color', action='store_true', help='Print the terminal view without colors or styles')
    report.add_argument('--fail-on', choices=SEVERITIES, metavar='{critical,warn,info}',
                        help=f'Exit with status {EXIT_FINDINGS} if a finding has this severity or a higher one')

    filters = parser.add_argument_group('filters')
    filters.add_argument('--type', dest='types', action='append', type=_type_list, metavar='TYPE[,TYPE]',
                         help='Only show these component types: activity (includes activity-alias), '
                              'activity-alias, service, receiver, provider')
    filters.add_argument('--only-unprotected', action='store_true',
                         help='Only show components any app can reach: no permission, or a normal-level one')
    filters.add_argument('--exclude-prefix', action='append', default=[], metavar='PREFIX',
                         help='Hide components whose class name starts with PREFIX (repeatable)')
    filters.add_argument('--include-sdk', action='store_true',
                         help='Show components of common SDKs (androidx, Firebase, Play services...), hidden by default')

    sdk = parser.add_argument_group('SDK levels')
    sdk.add_argument('--min-sdk', type=int, metavar='N', help='Override minSdkVersion (read from <uses-sdk> or apktool.yml otherwise)')
    sdk.add_argument('--target-sdk', type=int, metavar='N', help='Override targetSdkVersion (read from <uses-sdk> or apktool.yml otherwise)')

    parser.add_argument('--debug', action='store_true', help='Show the full traceback on unexpected errors')
    return parser


def main(argv=None):
    """Command-line entry point. Returns the exit code."""
    args = build_parser().parse_args(argv)
    to_stdout = args.output == '-' or (args.output is None and args.format is not None)
    fmt = args.format or format_for_path(args.output)
    term = Console(file=console.file, highlight=False, color_system=None) if args.no_color else console

    try:
        result = analyze(args.file, min_sdk=args.min_sdk, target_sdk=args.target_sdk,
                         types=[t for group in args.types or [] for t in group],
                         only_unprotected=args.only_unprotected,
                         exclude_prefixes=args.exclude_prefix, include_sdk=args.include_sdk)
        if not (args.quiet or to_stdout):
            render(result, term, args.output)
        if to_stdout or args.output:
            try:
                write_report(result, '-' if to_stdout else args.output, fmt)
            except OSError as e:
                error_console.print(f"[bold red][!] Error:[/bold red] Can't write {escape(args.output)}: "
                                    f"{escape(e.strerror or str(e))}")
                return 1
    except ManifestError as e:
        error_console.print(f"[bold red][!] Error:[/bold red] {escape(str(e))}")
        return 1
    except Exception as e:  # noqa: BLE001 - report anything else cleanly unless --debug
        if args.debug:
            raise
        error_console.print(f"[bold red][!] Unexpected error:[/bold red] {escape(str(e))}  [dim](run with --debug for the traceback)[/dim]")
        return 1

    if args.fail_on:
        failing = [f for f in result["findings"] if _at_least(f["severity"], args.fail_on)]
        if failing:
            error_console.print(f"[bold red][!][/bold red] {len(failing)} finding(s) at or above "
                                f"{args.fail_on}: failing (--fail-on {args.fail_on})")
            return EXIT_FINDINGS
    return 0


if __name__ == "__main__":
    sys.exit(main())
