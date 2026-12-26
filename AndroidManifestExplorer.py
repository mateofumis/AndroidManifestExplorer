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
import bisect
import datetime
import heapq
import html
import io
import json
import os
import re
import shlex
import struct
import sys
import zipfile
import zlib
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
from rich.theme import Theme

__version__ = "4.1.0"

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

# Framework attributes the analysis reads, by resource ID (from android.jar). In a binary manifest
# Android identifies android: attributes by these IDs, not by name, so obfuscated APKs can blank
# or change the names; the IDs are what count.
ANDROID_ATTRIBUTE_IDS = {
    0x01010000: 'theme', 0x01010001: 'label', 0x01010002: 'icon', 0x01010003: 'name',
    0x01010006: 'permission', 0x01010007: 'readPermission', 0x01010008: 'writePermission',
    0x01010009: 'protectionLevel', 0x0101000a: 'permissionGroup', 0x0101000b: 'sharedUserId',
    0x0101000e: 'enabled', 0x0101000f: 'debuggable', 0x01010010: 'exported', 0x01010011: 'process',
    0x01010012: 'taskAffinity', 0x01010013: 'multiprocess', 0x01010018: 'authorities',
    0x0101001b: 'grantUriPermissions', 0x0101001c: 'priority', 0x0101001d: 'launchMode', 0x01010024: 'value',
    0x01010025: 'resource', 0x01010026: 'mimeType', 0x01010027: 'scheme', 0x01010028: 'host',
    0x01010029: 'port', 0x0101002a: 'path', 0x0101002b: 'pathPrefix', 0x0101002c: 'pathPattern',
    0x01010202: 'targetActivity', 0x01010204: 'allowTaskReparenting', 0x0101020c: 'minSdkVersion',
    0x0101021b: 'versionCode', 0x0101021c: 'versionName', 0x01010270: 'targetSdkVersion',
    0x01010271: 'maxSdkVersion', 0x01010272: 'testOnly', 0x0101027f: 'backupAgent', 0x01010280: 'allowBackup',
    0x0101028e: 'required', 0x010103a9: 'isolatedProcess', 0x010103e3: 'ssp', 0x010103e4: 'sspPrefix',
    0x010103e5: 'sspPattern', 0x010104eb: 'fullBackupContent', 0x010104ec: 'usesCleartextTraffic',
    0x010104ee: 'autoVerify', 0x01010505: 'directBootAware', 0x01010527: 'networkSecurityConfig',
    0x01010572: 'compileSdkVersion', 0x01010599: 'foregroundServiceType', 0x0101061e: 'pathSuffix',
    0x0101061f: 'sspSuffix', 0x01010620: 'pathAdvancedPattern', 0x01010621: 'sspAdvancedPattern',
    0x0101063e: 'dataExtractionRules', 0x01010644: 'usesPermissionFlags',
}

# android:launchMode is stored as a number in binary manifests.
LAUNCH_MODES = {0: 'standard', 1: 'singleTop', 2: 'singleTask', 3: 'singleInstance', 4: 'singleInstancePerTask'}
# android:protectionLevel flags (attrs_manifest.xml); binary manifests store the level as a number.
PROTECTION_FLAGS = (
    (0x10, 'privileged'), (0x20, 'development'), (0x40, 'appop'), (0x80, 'pre23'), (0x100, 'installer'),
    (0x200, 'verifier'), (0x400, 'preinstalled'), (0x800, 'setup'), (0x1000, 'instant'), (0x2000, 'runtime'),
    (0x4000, 'oem'), (0x8000, 'vendorPrivileged'), (0x10000, 'textClassifier'), (0x80000, 'configurator'),
    (0x100000, 'incidentReportApprover'), (0x200000, 'appPredictor'), (0x400000, 'module'),
    (0x800000, 'companion'), (0x1000000, 'retailDemo'), (0x2000000, 'recents'), (0x4000000, 'role'),
    (0x8000000, 'knownSigner'),
)


def _prefixed(groups):
    return frozenset(prefix + name for prefix, text in groups.items() for name in text.split())


# Broadcasts only the system may send (<protected-broadcast> in the platform's core manifest,
# frameworks/base/core/res/AndroidManifest.xml). adb shell (uid 2000) can't send them either.
PROTECTED_BROADCASTS = _prefixed({
    'android.accounts.': "LOGIN_ACCOUNTS_CHANGED",
    'android.accounts.action.': "ACCOUNT_REMOVED VISIBLE_ACCOUNTS_CHANGED",
    'android.app.action.': """
        ACTION_PASSWORD_CHANGED ACTION_PASSWORD_EXPIRING ACTION_PASSWORD_FAILED
        ACTION_PASSWORD_SUCCEEDED AFFILIATED_PROFILE_TRANSFER_OWNERSHIP_COMPLETE
        APPLICATION_DELEGATION_SCOPES_CHANGED APP_BLOCK_STATE_CHANGED AUTOMATIC_ZEN_RULE_STATUS_CHANGED
        BUGREPORT_FAILED BUGREPORT_SHARE BUGREPORT_SHARING_DECLINED CHOOSE_PRIVATE_KEY_ALIAS
        CLOSE_NOTIFICATION_HANDLER_PANEL COMPLIANCE_ACKNOWLEDGEMENT_REQUIRED
        CONSOLIDATED_NOTIFICATION_POLICY_CHANGED DEVICE_ADMIN_DISABLED DEVICE_ADMIN_DISABLE_REQUESTED
        DEVICE_ADMIN_ENABLED DEVICE_OWNER_CHANGED DEVICE_POLICY_CONSTANTS_CHANGED
        DEVICE_POLICY_MANAGER_STATE_CHANGED DEVICE_POLICY_RESOURCE_UPDATED ENTER_CAR_MODE
        ENTER_CAR_MODE_PRIORITIZED ENTER_DESK_MODE EXIT_CAR_MODE EXIT_CAR_MODE_PRIORITIZED
        EXIT_DESK_MODE INTERRUPTION_FILTER_CHANGED INTERRUPTION_FILTER_CHANGED_INTERNAL
        KEYGUARD_PRIVATE_NOTIFICATIONS_CHANGED LOCK_TASK_ENTERING LOCK_TASK_EXITING
        LOST_MODE_LOCATION_UPDATE MANAGED_PROFILE_PROVISIONED MANAGED_USER_CREATED
        NETWORK_LOGS_AVAILABLE NEXT_ALARM_CLOCK_CHANGED NOTIFICATION_CHANNEL_BLOCK_STATE_CHANGED
        NOTIFICATION_CHANNEL_GROUP_BLOCK_STATE_CHANGED NOTIFICATION_LISTENER_ENABLED_CHANGED
        NOTIFICATION_POLICY_ACCESS_GRANTED_CHANGED NOTIFICATION_POLICY_CHANGED
        NOTIFY_PENDING_SYSTEM_UPDATE PROFILE_OWNER_CHANGED PROVISIONING_COMPLETED
        RESET_PROTECTION_POLICY_CHANGED SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED
        SECURITY_LOGS_AVAILABLE SHOW_DEVICE_MONITORING_DIALOG SHOW_NEW_USER_DISCLAIMER STATSD_STARTED
        SYSTEM_UPDATE_POLICY_CHANGED TRANSFER_OWNERSHIP_COMPLETE USER_ADDED USER_REMOVED USER_STARTED
        USER_STOPPED USER_SWITCHED
    """,
    'android.app.admin.action.': "DEVICE_FINANCING_STATE_CHANGED DEVICE_POLICY_CHANGED DEVICE_POLICY_SET_RESULT",
    'android.app.backup.intent.': "CLEAR INIT",
    'android.appwidget.action.': """
        APPWIDGET_DELETED APPWIDGET_DISABLED APPWIDGET_ENABLED APPWIDGET_ENABLE_AND_UPDATE
        APPWIDGET_HOST_RESTORED APPWIDGET_RESTORED APPWIDGET_UPDATE_OPTIONS
    """,
    'android.bluetooth.action.': """
        AUTO_ON_STATE_CHANGED CONNECTION_STATE_CHANGED CSIS_CONNECTION_STATE_CHANGED
        CSIS_DEVICE_AVAILABLE CSIS_SET_MEMBER_AVAILABLE HAP_CONNECTION_STATE_CHANGED
        HAP_DEVICE_AVAILABLE LE_AUDIO_ACTIVE_DEVICE_CHANGED LE_AUDIO_CONF_CHANGED
        LE_AUDIO_CONNECTION_STATE_CHANGED LE_AUDIO_GROUP_NODE_STATUS_CHANGED
        LE_AUDIO_GROUP_STATUS_CHANGED
    """,
    'android.bluetooth.adapter.action.': """
        BLE_ACL_CONNECTED BLE_ACL_DISCONNECTED BLE_STATE_CHANGED BLUETOOTH_ADDRESS_CHANGED
        CONNECTION_STATE_CHANGED DISCOVERY_FINISHED DISCOVERY_STARTED LOCAL_NAME_CHANGED
        SCAN_MODE_CHANGED STATE_CHANGED
    """,
    'android.bluetooth.device.action.': """
        ACL_CONNECTED ACL_DISCONNECTED ACL_DISCONNECT_REQUESTED ALIAS_CHANGED BATTERY_LEVEL_CHANGED
        BOND_STATE_CHANGED CLASS_CHANGED CONNECTION_ACCESS_CANCEL CONNECTION_ACCESS_REPLY
        CONNECTION_ACCESS_REQUEST ENCRYPTION_CHANGE FOUND KEY_MISSING MAS_INSTANCE NAME_CHANGED
        NAME_FAILED PAIRING_CANCEL PAIRING_REQUEST REMOTE_ISSUE_OCCURRED SDP_RECORD UUID
    """,
    'android.bluetooth.devicepicker.action.': "DEVICE_SELECTED LAUNCH",
    'android.bluetooth.input.profile.action.': "HANDSHAKE REPORT",
    'android.bluetooth.intent.': "DISCOVERABLE_TIMEOUT",
    'android.bluetooth.mapmce.profile.action.': """
        CONNECTION_STATE_CHANGED MESSAGE_DELETED_STATUS_CHANGED MESSAGE_DELIVERED_SUCCESSFULLY
        MESSAGE_READ_STATUS_CHANGED MESSAGE_RECEIVED MESSAGE_SENT_SUCCESSFULLY
    """,
    'android.bluetooth.pbap.profile.action.': "CONNECTION_STATE_CHANGED",
    'android.bluetooth.pbapclient.profile.action.': "CONNECTION_STATE_CHANGED",
    'android.bluetooth.sap.profile.action.': "CONNECTION_STATE_CHANGED",
    'android.btopp.intent.action.': """
        ACCEPT CONFIRM DECLINE HIDE HIDE_COMPLETE INCOMING_FILE_NOTIFICATION LIST OPEN OPEN_INBOUND
        OPEN_OUTBOUND RETRY STOP_HANDOVER_TRANSFER TRANSFER_COMPLETE USER_CONFIRMATION_TIMEOUT
        WHITELIST_DEVICE
    """,
    'android.companion.virtual.action.': "VIRTUAL_DEVICE_REMOVED",
    'android.content.action.': "PERMISSION_RESPONSE_RECEIVED REQUEST_PERMISSION",
    'android.content.jobscheduler.': "JOB_DEADLINE_EXPIRED JOB_DELAY_EXPIRED",
    'android.content.pm.action.': "SESSION_COMMITTED SESSION_UPDATED",
    'android.content.syncmanager.': "SYNC_ALARM",
    'android.hardware.display.action.': "WIFI_DISPLAY_STATUS_CHANGED",
    'android.hardware.hdmi.action.': "ON_ACTIVE_SOURCE_RECOVERED_DISMISS_UI OSD_MESSAGE",
    'android.hardware.usb.action.': """
        USB_ACCESSORY_ATTACHED USB_ACCESSORY_DETACHED USB_ACCESSORY_HANDSHAKE USB_DEVICE_ATTACHED
        USB_DEVICE_DETACHED USB_PORT_CHANGED USB_PORT_COMPLIANCE_CHANGED USB_STATE
    """,
    'android.intent.action.': """
        ACTION_DEFAULT_DATA_SUBSCRIPTION_CHANGED ACTION_DEFAULT_VOICE_SUBSCRIPTION_CHANGED
        ACTION_IDLE_MAINTENANCE_END ACTION_IDLE_MAINTENANCE_START ACTION_MANAGED_ROAMING_IND
        ACTION_MDN_STATE_CHANGED ACTION_POWER_CONNECTED ACTION_POWER_DISCONNECTED
        ACTION_PREFERRED_ACTIVITY_CHANGED ACTION_SET_RADIO_CAPABILITY_DONE
        ACTION_SET_RADIO_CAPABILITY_FAILED ACTION_SHUTDOWN ACTION_UNSOL_RESPONSE_OEM_HOOK_RAW
        ADVANCED_SETTINGS AIRPLANE_MODE ANR ANY_DATA_STATE APPLICATION_LOCALE_CHANGED
        APPLICATION_RESTRICTIONS_CHANGED BATTERY_CHANGED BATTERY_LEVEL_CHANGED BATTERY_LOW BATTERY_OKAY
        BOOT_COMPLETED CALL CALL_PRIVILEGED CANCEL_ENABLE_ROLLBACK CHARGING CONFIGURATION_CHANGED
        CONTENT_CHANGED DATA_SMS_RECEIVED DATA_STALL_DETECTED DATE_CHANGED DEVICE_CUSTOMIZATION_READY
        DEVICE_LOCKED_CHANGED DEVICE_STORAGE_FULL DEVICE_STORAGE_LOW DEVICE_STORAGE_NOT_FULL
        DEVICE_STORAGE_OK DISCHARGING DISTRACTING_PACKAGES_CHANGED DOCK_ACTIVE DOCK_EVENT DOCK_IDLE
        DOMAINS_NEED_VERIFICATION DREAMING_STARTED DREAMING_STOPPED DROPBOX_ENTRY_ADDED
        DYNAMIC_SENSOR_CHANGED EMERGENCY_CALLBACK_MODE_CHANGED EMERGENCY_CALL_STATE_CHANGED
        EXTERNAL_APPLICATIONS_AVAILABLE EXTERNAL_APPLICATIONS_UNAVAILABLE GET_RESTRICTION_ENTRIES
        GLOBAL_BUTTON HDMI_PLUGGED HEADSET_PLUG INCIDENT_REPORT_READY INPUT_METHOD_CHANGED
        INTENT_FILTER_NEEDS_VERIFICATION LOCALE_CHANGED LOCKED_BOOT_COMPLETED
        MAIN_USER_LOCKSCREEN_KNOWLEDGE_FACTOR_CHANGED MANAGED_PROFILE_ADDED MANAGED_PROFILE_AVAILABLE
        MANAGED_PROFILE_REMOVED MANAGED_PROFILE_UNAVAILABLE MANAGED_PROFILE_UNLOCKED
        MASTER_CLEAR_NOTIFICATION MEDIA_BAD_REMOVAL MEDIA_CHECKING MEDIA_EJECT MEDIA_MOUNTED MEDIA_NOFS
        MEDIA_REMOVED MEDIA_RESOURCE_GRANTED MEDIA_SHARED MEDIA_UNMOUNTABLE MEDIA_UNMOUNTED
        MEDIA_UNSHARED MY_PACKAGE_REPLACED MY_PACKAGE_SUSPENDED MY_PACKAGE_UNSUSPENDED NEW_OUTGOING_CALL
        OVERLAY_ADDED OVERLAY_CHANGED OVERLAY_PRIORITY_CHANGED OVERLAY_REMOVED PACKAGES_SUSPENDED
        PACKAGES_SUSPENSION_CHANGED PACKAGES_UNSUSPENDED PACKAGE_ADDED PACKAGE_CHANGED
        PACKAGE_DATA_CLEARED PACKAGE_ENABLE_ROLLBACK PACKAGE_FIRST_LAUNCH PACKAGE_FULLY_LOADED
        PACKAGE_FULLY_REMOVED PACKAGE_INSTALL PACKAGE_NEEDS_INTEGRITY_VERIFICATION
        PACKAGE_NEEDS_VERIFICATION PACKAGE_REMOVED PACKAGE_REMOVED_INTERNAL PACKAGE_REPLACED
        PACKAGE_RESTARTED PACKAGE_UNSTOPPED PACKAGE_UNSUSPENDED_MANUALLY PACKAGE_VERIFIED
        PENDING_INCIDENT_REPORTS_CHANGED PHONE_STATE PRECISE_CALL_STATE PRE_BOOT_COMPLETED
        PROFILE_ACCESSIBLE PROFILE_ADDED PROFILE_AVAILABLE PROFILE_INACCESSIBLE PROFILE_REMOVED
        PROFILE_UNAVAILABLE PROXY_CHANGE QUERY_PACKAGE_RESTART RADIO_TECHNOLOGY REBOOT
        ROLLBACK_COMMITTED SCREEN_OFF SCREEN_ON SERVICE_STATE SHOW_FOREGROUND_SERVICE_MANAGER SIG_STR
        SIM_STATE_CHANGED SPLIT_CONFIGURATION_CHANGED SUBSCRIPTION_INFO_RECORD_ADDED
        SUBSCRIPTION_PHONE_STATE SUB_DEFAULT_CHANGED THERMAL_EVENT TIMEZONE_CHANGED TIME_SET TIME_TICK
        TWILIGHT_CHANGED UID_REMOVED UNARCHIVE_PACKAGE USER_ACTIVITY_NOTIFICATION USER_ADDED
        USER_BACKGROUND USER_FOREGROUND USER_INFO_CHANGED USER_INITIALIZE USER_PRESENT USER_REMOVED
        USER_STARTED USER_STARTING USER_STOPPED USER_STOPPING USER_SWITCHED USER_UNLOCKED
        WALLPAPER_CHANGED internal_sim_state_changed
    """,
    'android.internal.policy.action.': "BURN_IN_PROTECTION",
    'android.location.': "MODE_CHANGED PROVIDERS_CHANGED",
    'android.location.action.': "GNSS_CAPABILITIES_CHANGED",
    'android.media.': """
        ACTION_SCO_AUDIO_STATE_UPDATED AUDIO_BECOMING_NOISY INTERNAL_RINGER_MODE_CHANGED_ACTION
        MASTER_BALANCE_CHANGED_ACTION MASTER_MONO_CHANGED_ACTION MASTER_MUTE_CHANGED_ACTION
        MASTER_VOLUME_CHANGED_ACTION RINGER_MODE_CHANGED SCO_AUDIO_STATE_CHANGED
        STREAM_DEVICES_CHANGED_ACTION STREAM_MUTE_CHANGED_ACTION VIBRATE_SETTING_CHANGED
        VOLUME_CHANGED_ACTION
    """,
    'android.media.action.': "HDMI_AUDIO_PLUG MICROPHONE_MUTE_CHANGED SPEAKERPHONE_STATE_CHANGED",
    'android.media.tv.action.': """
        CHANNEL_BROWSABLE_REQUESTED PARENTAL_CONTROLS_ENABLED_CHANGED
        PREVIEW_PROGRAM_ADDED_TO_WATCH_NEXT PREVIEW_PROGRAM_BROWSABLE_DISABLED
        WATCH_NEXT_PROGRAM_BROWSABLE_DISABLED
    """,
    'android.net.action.': "CLEAR_DNS_CACHE",
    'android.net.conn.': """
        BACKGROUND_DATA_SETTING_CHANGED CAPTIVE_PORTAL CAPTIVE_PORTAL_TEST_COMPLETED CONNECTIVITY_CHANGE
        CONNECTIVITY_CHANGE_IMMEDIATE CONNECTIVITY_CHANGE_SUPL DATA_ACTIVITY_CHANGE
        INET_CONDITION_ACTION NETWORK_CONDITIONS_MEASURED RESTRICT_BACKGROUND_CHANGED
        TETHER_STATE_CHANGED
    """,
    'android.net.nsd.': "STATE_CHANGED",
    'android.net.proxy.': "PAC_REFRESH",
    'android.net.scoring.': "SCORER_CHANGED SCORE_NETWORKS",
    'android.net.sip.': "SIP_SERVICE_UP",
    'android.net.sip.action.': "SIP_CALL_OPTION_CHANGED SIP_INCOMING_CALL SIP_REMOVE_PROFILE SIP_SERVICE_UP START_SIP",
    'android.net.wifi.': """
        CONFIGURED_NETWORKS_CHANGE LINK_CONFIGURATION_CHANGED PASSPOINT_ICON_RECEIVED RSSI_CHANGED
        SCAN_RESULTS STATE_CHANGE WIFI_AP_STATE_CHANGED WIFI_CREDENTIAL_CHANGED WIFI_STATE_CHANGED
    """,
    'android.net.wifi.action.': """
        NETWORK_SETTINGS_RESET PASSPOINT_DEAUTH_IMMINENT PASSPOINT_ICON PASSPOINT_LAUNCH_OSU_VIEW
        PASSPOINT_OSU_PROVIDERS_LIST PASSPOINT_SUBSCRIPTION_REMEDIATION REFRESH_USER_PROVISIONING
        WIFI_NETWORK_SUGGESTION_POST_CONNECTION WIFI_SCAN_AVAILABILITY_CHANGED
    """,
    'android.net.wifi.aware.action.': "WIFI_AWARE_RESOURCE_CHANGED WIFI_AWARE_STATE_CHANGED",
    'android.net.wifi.p2p.': "CONNECTION_STATE_CHANGE DISCOVERY_STATE_CHANGE PEERS_CHANGED STATE_CHANGED THIS_DEVICE_CHANGED",
    'android.net.wifi.p2p.action.': "WIFI_P2P_PERSISTENT_GROUPS_CHANGED",
    'android.net.wifi.rtt.action.': "WIFI_RTT_STATE_CHANGED",
    'android.net.wifi.supplicant.': "CONNECTION_CHANGE STATE_CHANGE",
    'android.nfc.action.': "ADAPTER_STATE_CHANGED PREFERRED_PAYMENT_CHANGED REQUIRE_UNLOCK_FOR_NFC TRANSACTION_DETECTED",
    'android.nfc.handover.intent.action.': "HANDOVER_SEND HANDOVER_SEND_MULTIPLE HANDOVER_STARTED TRANSFER_DONE TRANSFER_PROGRESS",
    'android.os.UpdateLock.': "UPDATE_LOCK_CHANGED",
    'android.os.action.': """
        ACTION_EFFECTS_SUPPRESSOR_CHANGED CHARGING DEVICE_IDLE_MODE_CHANGED DISCHARGING
        ENHANCED_DISCHARGE_PREDICTION_CHANGED LIGHT_DEVICE_IDLE_MODE_CHANGED
        LOW_POWER_STANDBY_ENABLED_CHANGED LOW_POWER_STANDBY_POLICY_CHANGED
        LOW_POWER_STANDBY_PORTS_CHANGED POWER_SAVE_MODE_CHANGED POWER_SAVE_MODE_CHANGED_INTERNAL
        POWER_SAVE_TEMP_WHITELIST_CHANGED POWER_SAVE_WHITELIST_CHANGED SCREEN_BRIGHTNESS_BOOST_CHANGED
        SETTING_RESTORED USER_RESTRICTIONS_CHANGED
    """,
    'android.os.storage.action.': "DISK_SCANNED VOLUME_STATE_CHANGED",
    'android.permission.': "CLEAR_APP_GRANTED_URI_PERMISSIONS GET_APP_GRANTED_URI_PERMISSIONS",
    'android.provider.Telephony.': """
        MMS_DOWNLOADED SECRET_CODE SIM_FULL SMS_CB_RECEIVED SMS_DELIVER SMS_RECEIVED SMS_REJECTED
        SMS_SERVICE_CATEGORY_PROGRAM_DATA_RECEIVED WAP_PUSH_DELIVER WAP_PUSH_RECEIVED
    """,
    'android.provider.action.': """
        DEFAULT_SMS_PACKAGE_CHANGED DEFAULT_SMS_PACKAGE_CHANGED_INTERNAL SMS_EMERGENCY_CB_RECEIVED
        SMS_MMS_DB_CREATED SMS_MMS_DB_LOST
    """,
    'android.safetycenter.action.': "REFRESH_SAFETY_SOURCES SAFETY_CENTER_ENABLED_CHANGED",
    'android.scheduling.action.': "REBOOT_READY",
    'android.se.omapi.action.': "SECURE_ELEMENT_STATE_CHANGED",
    'android.search.action.': "SEARCHABLES_CHANGED",
    'android.security.': "STORAGE_CHANGED",
    'android.security.action.': "KEYCHAIN_CHANGED KEY_ACCESS_CHANGED TRUST_STORE_CHANGED",
    'android.server.notification.action.': "DISABLE_NAS ENABLE_NAS LEARNMORE_NAS",
    'android.service.autofill.action.': "DELAYED_FILL",
    'android.service.ondeviceintelligence.': "MODEL_LOADED MODEL_UNLOADED",
    'android.settings.action.': "GRAYSCALE_CHANGED",
    'android.telecom.action.': """
        CURRENT_TTY_MODE_CHANGED DEFAULT_DIALER_CHANGED NUISANCE_CALL_STATUS_CHANGED
        PHONE_ACCOUNT_REGISTERED PHONE_ACCOUNT_UNREGISTERED POST_CALL SHOW_MISSED_CALLS_NOTIFICATION
    """,
    'android.telephony.action.': """
        ANOMALY_REPORTED CARRIER_CONFIG_CHANGED CARRIER_SIGNAL_DEFAULT_NETWORK_AVAILABLE
        CARRIER_SIGNAL_PCO_VALUE CARRIER_SIGNAL_REDIRECTED CARRIER_SIGNAL_REQUEST_NETWORK_FAILED
        CARRIER_SIGNAL_RESET DEFAULT_SMS_SUBSCRIPTION_CHANGED DEFAULT_SUBSCRIPTION_CHANGED
        MULTI_SIM_CONFIG_CHANGED NETWORK_COUNTRY_CHANGED PRIMARY_SUBSCRIPTION_LIST_CHANGED SECRET_CODE
        SERVICE_PROVIDERS_UPDATED SHOW_NOTICE_ECM_BLOCK_OTHERS SHOW_VOICEMAIL_NOTIFICATION
        SIM_APPLICATION_STATE_CHANGED SIM_CARD_STATE_CHANGED SIM_SLOT_STATUS_CHANGED
        SUBSCRIPTION_CARRIER_IDENTITY_CHANGED SUBSCRIPTION_PLANS_CHANGED
        SUBSCRIPTION_SPECIFIC_CARRIER_IDENTITY_CHANGED TOGGLE_PROVISION
    """,
    'android.telephony.euicc.action.': "OTA_STATUS_CHANGED",
    'android.telephony.ims.action.': "RCS_SINGLE_REGISTRATION_CAPABILITY_UPDATE WFC_IMS_REGISTRATION_ERROR",
    'android.telephony.satellite.action.': "SATELLITE_START_NON_EMERGENCY_SESSION SATELLITE_SUBSCRIBER_ID_LIST_CHANGED",
})

# Patterns of secrets worth reporting in <meta-data> values: (what it is, pattern, review priority).
SECRET_PATTERNS = (
    ("AWS access key ID", re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'), 'review'),
    ("private key", re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'), 'review'),
    ("Stripe secret key", re.compile(r'\b[rs]k_live_[0-9A-Za-z]{20,}'), 'review'),
    ("Slack token", re.compile(r'\bxox[abposr]-[0-9A-Za-z-]{10,}'), 'review'),
    ("GitHub token", re.compile(r'\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,})'), 'review'),
    ("Google OAuth client secret", re.compile(r'\bGOCSPX-[0-9A-Za-z_-]{28}'), 'review'),
    ("Mapbox secret token", re.compile(r'\bsk\.eyJ[0-9A-Za-z_.-]{20,}'), 'review'),
    ("Google API key", re.compile(r'\bAIza[0-9A-Za-z_-]{35}'), 'caution'),
)
# <meta-data> names whose value is a credential whatever it looks like.
SECRET_METADATA_NAMES = {'com.facebook.sdk.ClientToken': ("Facebook client token", 'caution')}
# Names that suggest a secret; such a value is reported as a possible secret.
_SECRET_NAME_HINT = re.compile(r'secret|passw|private.?key|token|api.?key', re.I)

# Component tag -> how to show it (COMPONENT_COMMANDS says how to trigger it).
COMPONENTS = {
    'activity':       {'color': 'green',   'label': 'ACTIVITY'},
    'activity-alias': {'color': 'green',   'label': 'ACTIVITY-ALIAS'},
    'receiver':       {'color': 'magenta', 'label': 'RECEIVER'},
    'service':        {'color': 'blue',    'label': 'SERVICE'},
    'provider':       {'color': 'cyan',    'label': 'PROVIDER'},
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


_DOUBLE_QUOTE_SPECIALS = re.compile(r'(["\\$`])')
_PLAIN_ARGUMENT = re.compile(r'[\w.:/@%+,=-]+')


def _sq(value):
    """Quote a value for the device shell: in single quotes, or in double quotes if it contains one."""
    if "'" not in value:
        return f"'{value}'"
    return '"' + _DOUBLE_QUOTE_SPECIALS.sub(r'\\\1', value) + '"'


def _arg(value):
    """A value as one device-shell argument: as is when it's plainly safe, quoted otherwise.

    Names come from the manifest, which an attacker may have written: quoting keeps a crafted
    action or class name ('x;reboot', 'Outer$Inner') from changing the command the user runs.
    """
    return value if _PLAIN_ARGUMENT.fullmatch(value) else _sq(value)


def _adb_shell(device_cmd):
    """'adb shell "<device command>"', escaped so the host shell passes the command on unchanged."""
    return 'adb shell "' + _DOUBLE_QUOTE_SPECIALS.sub(r'\\\1', device_cmd) + '"'


def _am_start(action, target, uri=None, mime=None, explicit=False):
    parts = ["am start -W -a", _arg(action)]
    if uri is not None:
        parts += ["-d", _sq(uri)]
    if mime is not None:
        parts += ["-t", _sq(mime)]
    parts += ["-n", _arg(target)] if explicit else [_arg(target)]
    return _adb_shell(" ".join(parts))


def _drozer_start(action, package_name, component, uri=None, mime=None):
    """The Drozer command for a deep link or MIME-type intent.

    Drozer can't limit an implicit intent to one package (am start can), so without the
    component Android may show a chooser or pick another app: the command names it.
    """
    parts = ["run app.activity.start --action", _dz(action)]
    if uri is not None:
        parts += ["--data-uri", _dz(uri)]
    if mime is not None:
        parts += ["--mimetype", _dz(mime)]
    if component:
        parts += ["--component", _dz(package_name), _dz(component)]
    return " ".join(parts)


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
        auto_verify = get_attr(intent, 'autoVerify') == 'true'

        # (URI as declared, concrete test URI, host Android verifies for an App Link or None)
        uris = []
        for scheme in schemes:
            web = auto_verify and scheme in ('http', 'https')
            for host, port in authorities:
                port_part = f":{port}" if port else ""
                shown, test = f"{scheme}://{host}{port_part}", f"{scheme}://{_sample_host(host)}{port_part}"
                # Android verifies a wildcard host through the domain under it.
                verified = host.lstrip('*.') if web and host != '*' else None
                if paths:
                    for kind, value in paths:
                        path_shown, path_test = _path_forms(kind, value)
                        uris.append((shown + path_shown, test + path_test, verified))
                else:
                    uris.append((shown, test, verified))
            for kind, value in ssps:
                ssp_shown, ssp_test = _path_forms(kind, value, is_ssp=True)
                uris.append((f"{scheme}:{ssp_shown}", f"{scheme}:{ssp_test}", None))
            if not authorities and not ssps:
                uris.append((f"{scheme}://", f"{scheme}://", None))
        uris = _dedupe(uris)

        if uris:
            for action, (shown, test, verified), mime in product(actions, uris, mime_types or [None]):
                entry = {"uri": shown, "test_uri": test}
                if mime is not None:
                    entry["mime_type"] = mime
                entry.update({
                    "action": action,
                    "has_default_category": has_default,
                    "auto_verify": auto_verify,
                })
                if verified:
                    entry["assetlinks_url"] = f"https://{verified}/.well-known/assetlinks.json"
                entry["attack_command"] = _am_start(action, target, test, mime, explicit)
                entry["drozer_command"] = _drozer_start(action, package_name, component, test, mime)
                results.append(entry)
        elif mime_types:
            for action, mime in product(actions, mime_types):
                results.append({
                    "mime_type": mime, "action": action,
                    "has_default_category": has_default,
                    "attack_command": _am_start(action, target, mime=mime, explicit=explicit),
                    "drozer_command": _drozer_start(action, package_name, component, mime=mime),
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


def read_sdk_levels(root, manifest_path, min_sdk=None, target_sdk=None, apktool_yml='auto'):
    """minSdkVersion and targetSdkVersion of the app, and where they came from.

    Looks at <uses-sdk> first, then at apktool.yml (apktool moves <uses-sdk> there when it
    decodes an APK): by default the one next to the manifest, or the path given, or none if
    apktool_yml is None. min_sdk and target_sdk, from the command line, override both.
    """
    levels = {"minSdkVersion": None, "targetSdkVersion": None}
    sources = []

    uses_sdk = root.find('uses-sdk')
    if uses_sdk is not None:
        for key in levels:
            levels[key] = _sdk_int(get_attr(uses_sdk, key))
        if any(v is not None for v in levels.values()):
            sources.append("uses-sdk")

    if apktool_yml == 'auto':
        apktool_yml = Path(manifest_path).with_name("apktool.yml")
    if all(v is None for v in levels.values()) and apktool_yml is not None:
        try:
            text = Path(apktool_yml).read_text(encoding="utf-8", errors="replace")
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
# Findings: rules and review priorities
# --------------------------------------------------------------------------

# How soon a finding deserves a look: an observation to validate, not a vulnerability severity.
PRIORITIES = ('review', 'caution', 'info')
# The names --fail-on accepted before 4.0.0.
LEGACY_PRIORITIES = {'critical': 'review', 'warn': 'caution'}
# Theme styles for each priority, plain and bold (see _priority_theme). Red is kept for errors.
PRIORITY_STYLE = {p: f'priority.{p}' for p in PRIORITIES}
PRIORITY_BADGE = {p: f'priority.{p}.badge' for p in PRIORITIES}
PRIORITY_COLORS = {'review': '#FF9F43', 'caution': '#EACD45', 'info': '#60A5FA'}
# 16-colour terminals have no orange (Rich would show it as bright red).
PRIORITY_COLORS_16 = {'review': 'bright_magenta', 'caution': 'yellow', 'info': 'blue'}

# rule id -> (review priority, title, description). The ids appear in the JSON, SARIF and Markdown reports.
RULES = {
    'debuggable': ('review', "App is debuggable",
                   'android:debuggable="true" lets anyone with ADB access debug the app, read its data and run code in its process.'),
    'allow-backup': ('review', "App data can be backed up",
                     'android:allowBackup="true" lets "adb backup" copy the app\'s private data when the app targets '
                     'SDK 30 or lower; from SDK 31, cloud backup and device-to-device transfer still copy it.'),
    'shared-user-id': ('caution', "App shares a user ID",
                       "android:sharedUserId makes the app share a Linux user ID, and so its data, with other apps signed with the same key."),
    'cleartext-traffic': ('caution', "Cleartext traffic allowed",
                          "The app permits unencrypted HTTP traffic, open to man-in-the-middle attacks: through "
                          'android:usesCleartextTraffic="true", its network security config, or the default for '
                          "apps targeting SDK 27 or lower."),
    'user-certificates': ('caution', "User-installed CAs trusted",
                          "The app trusts certificate authorities the user installs, so anyone who can add a CA to the "
                          "device can intercept its HTTPS traffic. Apps targeting SDK 23 or lower do this by default."),
    'expired-pin-set': ('caution', "Certificate pins expired",
                        "Android stops enforcing a <pin-set> after its expiration date."),
    'test-only': ('info', "Test-only APK", 'android:testOnly="true" marks a test or debug build.'),
    'network-security-config': ('info', "Custom network security config",
                                "Review the network security policy: trusted CAs, cleartext domains and certificate pinning."),
    'hardcoded-secret': ('caution', "Secret in the manifest",
                         "A <meta-data> value looks like an API key, token or other credential. Anyone with the APK can read it."),
    'app-links': ('info', "App Links",
                  "Intent filters with android:autoVerify: Android opens these https links in the app only if each "
                  "host's assetlinks.json lists the app's signing certificate."),
    'task-hijacking': ('caution', "Task hijacking (StrandHogg)",
                       "Task settings that let a malicious app with the same taskAffinity put its activity in the "
                       "app's task, over the app's own screens, on Android 10 and earlier."),
    'file-provider-root-path': ('caution', "FileProvider shares the filesystem root",
                                "<root-path> lets the FileProvider grant access to any file the app can read, "
                                "including its private data, whenever the app shares a URI it didn't build itself."),
    'file-provider-broad-path': ('info', "FileProvider shares a whole directory",
                                 "A path of '.' or '/' shares the whole directory rather than one subfolder."),
    'accessibility-service': ('info', "Accessibility service",
                              "Once the user enables it, it can read the screen and act for the user. "
                              "Common in banking trojans: check that it fits the app's purpose."),
    'notification-listener': ('info', "Notification listener",
                              "Once the user allows it, it reads every notification, including one-time codes."),
    'device-admin': ('info', "Device admin receiver",
                     "Once activated, it can lock or wipe the device and makes the app harder to uninstall."),
    'sms-receiver': ('info', "Receives SMS",
                     "Reads incoming text messages, including one-time codes; a high priority lets it see them first."),
    'install-packages': ('info', "Can install other apps",
                         "REQUEST_INSTALL_PACKAGES lets the app ask the user to install other APKs, as droppers do."),
    'overlay-permission': ('info', "Can draw over other apps",
                           "SYSTEM_ALERT_WINDOW lets the app show windows over other apps (overlay phishing, tapjacking)."),
    'exported-without-permission': ('review', "Exported component without permission",
                                    "Any app on the device can reach this component."),
    'normal-permission': ('review', "Component protected by a normal permission",
                          "A normal-level permission is granted to any app that requests it, so it doesn't restrict access."),
    'undeclared-permission': ('caution', "Component protected by an undeclared permission",
                              "The app doesn't declare the permission. An app installed earlier can declare it and "
                              "grant it to itself (permission squatting)."),
    'dangerous-permission': ('caution', "Component protected by a dangerous permission",
                             "Any app the user grants the permission to can reach the component."),
    'special-access-permission': ('caution', "Component protected by a special-access permission",
                                  "Any app the user allows in Settings can reach the component."),
    'unknown-permission-level': ('caution', "Component protected by a permission of unknown level",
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

SCHEMA_VERSION = 3

# Rules that flag what an app can do rather than a weakness: for malware triage.
MALWARE_TRIAGE_RULES = ('accessibility-service', 'notification-listener', 'device-admin', 'sms-receiver',
                        'install-packages', 'overlay-permission')

# Rules about who can reach an exported component (see _assess): their message is its exposure.
# Every other finding gives security context about the app.
EXPOSURE_RULES = ('exported-without-permission', 'normal-permission', 'undeclared-permission', 'dangerous-permission',
                  'special-access-permission', 'unknown-permission-level', 'signature-permission',
                  'system-permission', 'launcher-activity')


def _context_label(rule_id):
    """How a finding's message is labelled: 'Exposure' for who can reach a component, else 'Security Context'."""
    return "Exposure" if rule_id in EXPOSURE_RULES else "Security Context"


def _priority_rank(item):
    return PRIORITIES.index(item["review_priority"])


def _lower(priority):
    """The next review priority down (info stays info)."""
    return PRIORITIES[min(PRIORITIES.index(priority) + 1, len(PRIORITIES) - 1)]


def _finding(rule_id, message, priority=None, **where):
    """A finding: rule, review priority (the rule's own unless given), message, then where it is."""
    return {"rule_id": rule_id, "review_priority": priority or RULES[rule_id][0], "message": message, **where}


def _at_least(priority, threshold):
    """True if priority is threshold or comes before it."""
    return PRIORITIES.index(priority) <= PRIORITIES.index(threshold)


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
        for key in ("networkSecurityConfig", "dataExtractionRules", "fullBackupContent"):
            value = get_attr(app_tag, key)
            if value is not None:
                flags[key] = _bool(value)
    return flags


def _backup_assessment(flags, package_name, target):
    """Review priority and message for android:allowBackup="true", which depend on targetSdkVersion and backup rules."""
    if target is not None and target >= 31:
        priority = 'caution'
        message = ("Cloud backup and device-to-device transfer copy the app's data. 'adb backup' no longer "
                   f"does: the app targets SDK {target} (31 or higher).")
    else:
        priority = 'review'
        message = f"Potential data theft via 'adb backup {package_name}'."
    rules = [(key, flags[key]) for key in ("dataExtractionRules", "fullBackupContent") if key in flags]
    if rules:
        priority = _lower(priority)
        listed = ", ".join(f"{key}={_flag_text(value)}" for key, value in rules)
        message += f" Backup rules are set ({listed}): check which files they leave in."
    return priority, message


def _flag_findings(flags, package_name, root_line, app_line, target=None):
    findings = []
    for flag, rule_id, applies, note in FLAG_RULES:
        value = flags.get(flag)
        if value is None or not applies(value):
            continue
        priority, message = RULES[rule_id][0], note.format(package=package_name)
        if flag == "allowBackup":
            priority, message = _backup_assessment(flags, package_name, target)
        findings.append(_finding(rule_id, message, priority, flag=flag, value=value,
                                 line=root_line if flag == "sharedUserId" else app_line))
    return findings


def _trusts_user_cas(config):
    """(trusts user-installed CAs, and lets them override pins) for a network security config element."""
    users = [c for c in config.findall('trust-anchors/certificates') if c.get('src') == 'user']
    return bool(users), any(c.get('overridePins') == 'true' for c in users)


def _network_findings(flags, target, resources, line, debuggable):
    """Cleartext traffic, user CAs and pinning: from the network security config when it can be
    read, else from the defaults for the app's targetSdkVersion.

    Returns (findings, whether the config was read).
    """
    config_ref = flags.get("networkSecurityConfig")
    if config_ref is not None and not isinstance(config_ref, str):
        config_ref = _flag_text(config_ref)     # a tampered manifest can give a boolean
    if config_ref:
        loaded = resources.xml(config_ref) if resources is not None else None
        if loaded is None:
            return [], False
        root, lines, path = loaded
        return _security_config_findings(root, lines, path, target=target, debuggable=debuggable,
                                         name=config_ref), True

    findings = []
    if target is not None and target < 28 and "usesCleartextTraffic" not in flags:
        findings.append(_finding(
            'cleartext-traffic', f"Cleartext HTTP is allowed by default: the app targets SDK {target} (below 28) "
            "and doesn't set android:usesCleartextTraffic.",
            flag="usesCleartextTraffic", value="default (true)", line=line))
    if target is not None and target < 24:
        findings.append(_finding(
            'user-certificates', f"User-installed CAs are trusted by default: the app targets SDK {target} "
            "(below 24) and has no network security config.",
            flag="networkSecurityConfig", value="none", line=line))
    return findings, False


def _security_config_findings(root, lines, path, target=None, debuggable=False, name=None):
    """Findings from a network security config file; name is how the manifest refers to it."""
    findings = []

    def add(rule_id, message, element, value, priority=None):
        findings.append(_finding(rule_id, message, priority, subject=name or path, value=value,
                                 file=path, line=lines.get(element)))

    base = root.find('base-config')
    cleartext = base.get('cleartextTrafficPermitted') if base is not None else None
    if cleartext == 'true':
        add('cleartext-traffic', "The base config allows cleartext HTTP to every domain.",
            base, "cleartextTrafficPermitted=true")
    elif cleartext is None and target is not None and target < 28:
        add('cleartext-traffic', "Cleartext HTTP is allowed by default: the base config doesn't set "
            f"cleartextTrafficPermitted and the app targets SDK {target} (below 28).",
            base if base is not None else root, "default (true)")

    trusts, overrides = _trusts_user_cas(base) if base is not None else (False, False)
    if trusts:
        add('user-certificates', "The base config trusts user-installed CAs for every domain"
            + (", and they override certificate pins." if overrides else "."), base, "certificates src=user")
    elif (base is None or base.find('trust-anchors') is None) and target is not None and target < 24:
        add('user-certificates', "User-installed CAs are trusted by default: the base config doesn't set "
            f"trust anchors and the app targets SDK {target} (below 24).",
            base if base is not None else root, "default (system + user)")

    today = datetime.date.today()
    for config in root.iter('domain-config'):
        domains = ", ".join(d.text.strip() for d in config.findall('domain') if d.text and d.text.strip())
        domains = domains or "its domains"
        if config.get('cleartextTrafficPermitted') == 'true':
            add('cleartext-traffic', f"Cleartext HTTP is allowed to {domains}.", config,
                "cleartextTrafficPermitted=true", priority='info')
        trusts, overrides = _trusts_user_cas(config)
        if trusts:
            add('user-certificates', f"User-installed CAs are trusted for {domains}"
                + (", and they override certificate pins." if overrides else "."), config, "certificates src=user")
        for pin_set in config.findall('pin-set'):
            expiration = pin_set.get('expiration')
            try:
                expired = expiration and datetime.date.fromisoformat(expiration.strip()) < today
            except ValueError:
                expired = False
            if expired:
                add('expired-pin-set', f"The certificate pins for {domains} expired on {expiration.strip()}: "
                    "Android no longer enforces them.", pin_set, f"expiration={expiration.strip()}")

    debug = root.find('debug-overrides')
    if debug is not None and _trusts_user_cas(debug)[0]:
        if debuggable:
            add('user-certificates', "debug-overrides trust user-installed CAs, and the app is debuggable, "
                "so they apply.", debug, "certificates src=user")
        else:
            add('user-certificates', "debug-overrides trust user-installed CAs. They apply only to debuggable "
                "builds, and this one isn't.", debug, "certificates src=user", priority='info')
    return findings


def _all_components(app_tag, package_name, types=COMPONENTS):
    """(type, element, full class name) for every named component, in document order by type."""
    if app_tag is None:
        return
    for comp_type in types:
        for node in app_tag.findall(comp_type):
            name = get_attr(node, 'name')
            if name:
                yield comp_type, node, resolve_class_name(name, package_name)


def _secret_in(name, value):
    """(what it is, review priority) if a <meta-data> name and value look like a credential, else None."""
    if name in SECRET_METADATA_NAMES and value:
        return SECRET_METADATA_NAMES[name]
    for label, pattern, priority in SECRET_PATTERNS:
        if pattern.search(value):
            return label, priority
    if _SECRET_NAME_HINT.search(name) and len(value) >= 16 and not value.startswith(('@', '$')) \
            and not re.fullmatch(r'[\d.]+|true|false', value):
        return "possible secret", 'info'
    return None


def _secret_findings(root, resources, lines):
    findings = []
    for meta in root.iter('meta-data'):
        name = get_attr(meta, 'name') or ''
        value = get_attr(meta, 'value')
        resource = get_attr(meta, 'resource')
        if value is None and resource and resources is not None and _parse_ref(resource, 'string'):
            value = resources.value(resource)
        if not value:
            continue
        found = _secret_in(name, value)
        if found:
            label, priority = found
            findings.append(_finding('hardcoded-secret', f"{label[0].upper() + label[1:]} in <meta-data> {name}.",
                                     priority, subject=f"meta-data {name}", value=value, line=lines.get(meta)))
    return findings


def _app_link_findings(app_tag, package_name, lines):
    """One finding listing the assetlinks.json files Android checks for the app's App Links."""
    urls, first = [], None
    for comp_type, node, _ in _all_components(app_tag, package_name, ('activity', 'activity-alias')):
        for intent in node.findall('intent-filter'):
            if get_attr(intent, 'autoVerify') != 'true':
                continue
            schemes = {get_attr(d, 'scheme') for d in intent.findall('data')}
            if not schemes & {'http', 'https'}:
                continue
            for data in intent.findall('data'):
                host = get_attr(data, 'host')
                if host and host != '*':
                    urls.append(f"https://{host.lstrip('*.')}/.well-known/assetlinks.json")
                    first = intent if first is None else first
    urls = _dedupe(urls)
    if not urls:
        return []
    return [_finding('app-links', f"android:autoVerify on {len(urls)} host(s): check that each assetlinks.json "
                     "lists the app's signing certificate, or the links open in the browser instead.",
                     subject="App Links", value=" ".join(urls), line=lines.get(first))]


def _task_findings(app_tag, package_name, sdk, lines):
    """Task hijacking (StrandHogg) settings of each activity."""
    if app_tag is None:
        return []
    min_sdk = sdk.get("minSdkVersion")
    patched = min_sdk is not None and min_sdk >= 30
    app_affinity = get_attr(app_tag, 'taskAffinity')
    app_reparent = get_attr(app_tag, 'allowTaskReparenting')
    findings = []
    for _, node, name in _all_components(app_tag, package_name, ('activity',)):
        own_affinity = get_attr(node, 'taskAffinity')
        affinity = own_affinity if own_affinity is not None else (app_affinity if app_affinity is not None else package_name)
        if affinity == '':
            continue   # taskAffinity="" keeps other apps' activities out of the task
        reasons = []
        if get_attr(node, 'launchMode') == 'singleTask':
            reasons.append('launchMode="singleTask"')
        if (get_attr(node, 'allowTaskReparenting') or app_reparent) == 'true':
            reasons.append('allowTaskReparenting="true"')
        if reasons:
            message = (f"{' and '.join(reasons)} with task affinity '{affinity}': an app that declares the same "
                       "taskAffinity can put its own activity in this task, over the app's screens (StrandHogg). ")
            message += (f"Android 11 fixed this, and the app's minSdkVersion is {min_sdk}." if patched else
                        "This works on Android 10 and earlier; Google's fix for apps is minSdkVersion 30.")
            priority = 'info' if patched else 'caution'
        elif own_affinity is not None and affinity != package_name:
            message = (f"Custom taskAffinity '{affinity}': activities started in a new task join that task. "
                       "An affinity set to another app's package name is how hijacking apps reach that app's task.")
            priority = 'info'
        else:
            continue
        findings.append(_finding('task-hijacking', message, priority, component=name, type='activity',
                                 line=lines.get(node)))
    return findings


SMS_ACTIONS = {'android.provider.Telephony.SMS_RECEIVED', 'android.provider.Telephony.SMS_DELIVER',
               'android.intent.action.DATA_SMS_RECEIVED'}
# (component type, rule, binding permission, intent filter action) of capabilities worth a look in triage.
CAPABILITY_COMPONENTS = (
    ('service', 'accessibility-service', 'android.permission.BIND_ACCESSIBILITY_SERVICE',
     'android.accessibilityservice.AccessibilityService'),
    ('service', 'notification-listener', 'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE',
     'android.service.notification.NotificationListenerService'),
    ('receiver', 'device-admin', 'android.permission.BIND_DEVICE_ADMIN', 'android.app.action.DEVICE_ADMIN_ENABLED'),
)
CAPABILITY_PERMISSIONS = {
    'android.permission.REQUEST_INSTALL_PACKAGES': 'install-packages',
    'android.permission.SYSTEM_ALERT_WINDOW': 'overlay-permission',
}


def _filter_actions(node):
    return {get_attr(a, 'name') for intent in node.findall('intent-filter') for a in intent.findall('action')}


def _capability_message(rule_id):
    _, title, description = RULES[rule_id]
    return f"{title}: {description[0].lower()}{description[1:]}"


def _capability_findings(root, app_tag, package_name, lines):
    """Malware-triage indicators: sensitive services and receivers, and permissions to install or overlay."""
    findings = []
    for comp_type, node, name in _all_components(app_tag, package_name, ('service', 'receiver')):
        actions = _filter_actions(node)
        for wanted_type, rule_id, permission, action in CAPABILITY_COMPONENTS:
            if comp_type == wanted_type and (get_attr(node, 'permission') == permission or action in actions):
                findings.append(_finding(rule_id, _capability_message(rule_id),
                                         component=name, type=comp_type, line=lines.get(node)))
        if comp_type == 'receiver' and actions & SMS_ACTIONS:
            priority = max((_sdk_int(get_attr(i, 'priority')) or 0 for i in node.findall('intent-filter')
                            if {get_attr(a, 'name') for a in i.findall('action')} & SMS_ACTIONS), default=0)
            message = "Receives incoming SMS, including one-time codes"
            message += f", with intent filter priority {priority}." if priority > 0 else "."
            findings.append(_finding('sms-receiver', message, component=name, type=comp_type, line=lines.get(node)))
    seen = set()
    for tag in root:
        rule_id = CAPABILITY_PERMISSIONS.get(get_attr(tag, 'name')) if tag.tag in PERMISSION_TAGS else None
        if rule_id and rule_id not in seen:
            seen.add(rule_id)
            findings.append(_finding(rule_id, _capability_message(rule_id),
                                     subject=f"uses-permission {get_attr(tag, 'name')}", line=lines.get(tag)))
    return findings


FILE_PROVIDER_PATHS = 'android.support.FILE_PROVIDER_PATHS'


def _file_provider_findings(app_tag, package_name, resources):
    """<root-path> and whole-directory shares in the path files of FileProviders."""
    findings = []
    if resources is None:
        return findings
    for _, node, name in _all_components(app_tag, package_name, ('provider',)):
        for meta in node.findall('meta-data'):
            ref = get_attr(meta, 'resource')
            loaded = resources.xml(ref) if get_attr(meta, 'name') == FILE_PROVIDER_PATHS and ref else None
            if loaded is None:
                continue
            paths, lines, path_file = loaded
            for element in paths:
                if not isinstance(element.tag, str) or not element.tag.endswith('-path'):
                    continue
                path = (element.get('path') or '').strip()
                shown = f'<{element.tag} name="{element.get("name") or ""}" path="{path}">'
                if element.tag == 'root-path':
                    rule_id = 'file-provider-root-path'
                    message = f"{name} shares the filesystem root."
                elif path in ('', '.', '/'):
                    rule_id = 'file-provider-broad-path'
                    message = f"{name} shares the whole {element.tag[:-5]} directory."
                else:
                    continue
                findings.append(_finding(rule_id, message, component=name, type='provider', subject=ref,
                                         value=shown, file=path_file, line=lines.get(element)))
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


def _all_requested_permissions(root):
    """Every permission the app requests, in document order."""
    return _dedupe(get_attr(tag, 'name') for tag in root if tag.tag in PERMISSION_TAGS and get_attr(tag, 'name'))


def _app_version(root, apktool_yml=None):
    """versionCode and versionName, from the manifest or (apktool moves them there) apktool.yml."""
    version = {"code": get_attr(root, 'versionCode'), "name": get_attr(root, 'versionName')}
    if version["code"] is None and version["name"] is None and apktool_yml is not None:
        try:
            text = Path(apktool_yml).read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        for key, field in (("code", "versionCode"), ("name", "versionName")):
            match = re.search(rf"^\s*{field}:\s*(.+?)\s*$", text, re.M)
            if match:
                version[key] = match.group(1).strip("'\"")
    return version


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


# Provider commands: (key in the JSON, label shown next to it).
PROVIDER_COMMANDS = (
    ("adb_command", None),
    ("sqli_test", "SQLi test"),
    ("sqli_error_test", "SQLi test: a syntax error shows unsanitized input"),
    ("sqli_projection_test", "SQLi test: lists the tables"),
    ("lfi_test", "path traversal test"),
    ("lfi_encoded_test", "path traversal test, URL-encoded"),
)


def _provider_commands(authority, package_name):
    uri = f"content://{authority}/"
    # The app's default SharedPreferences file: private, and present in many apps.
    target = f"data/data/{package_name}/shared_prefs/{package_name}_preferences.xml"
    query = f"content query --uri {_arg(uri)}"
    return {
        "authority":   authority,
        "adb_command": _adb_shell(query),
        "sqli_test":   _adb_shell(f"{query} --where '1=1'"),
        "sqli_error_test": _adb_shell(f"{query} --where {_sq(chr(39))}"),
        "sqli_projection_test": _adb_shell(f"{query} --projection '* FROM sqlite_master--'"),
        "lfi_test":    _adb_shell(f"content read --uri {_arg(uri + '../' * 8 + target)}"),
        # For providers that decode the path, such as with Uri.getLastPathSegment().
        "lfi_encoded_test": _adb_shell(f"content read --uri {_arg(uri + '..%2F' * 8 + target.replace('/', '%2F'))}"),
    }


# How adb starts each component type.
COMPONENT_COMMANDS = {'activity': 'am start', 'activity-alias': 'am start',
                      'receiver': 'am broadcast', 'service': 'am startservice'}


def _command_variants(comp_type, node):
    """(action, categories) of each intent filter action, or [(None, ())] without any.

    Explicit intents skip intent filter matching, but the component's code often checks the
    action, so each action gets its own command. Activity filters with <data> are left to the
    deep link commands.
    """
    variants = []
    for intent in node.findall('intent-filter'):
        if comp_type in ('activity', 'activity-alias') and intent.find('data') is not None:
            continue
        categories = tuple(get_attr(c, 'name') for c in intent.findall('category')
                           if get_attr(c, 'name') and get_attr(c, 'name') != CATEGORY_DEFAULT)
        variants += [(get_attr(a, 'name'), categories) for a in intent.findall('action') if get_attr(a, 'name')]
    return _dedupe(variants) or [(None, ())]


def _component_commands(comp_type, node, package_name, full_name, permission, extras=()):
    """adb commands that reach the component, one per intent filter action, and notes on when they can't work.

    extras are the Intent extras the component reads (from smali or DEX): each command sends them.
    """
    target = _arg(f"{package_name}/{full_name}")
    variants = _command_variants(comp_type, node)
    extra_args = []
    for extra in extras:
        am = EXTRA_TYPES.get(extra["type"], (None, None, None))[0]
        if am:
            extra_args += [am[0], _arg(extra["name"]), _arg(am[1])]

    def command(verb, action, categories):
        parts = [verb, "-n", target]
        if action:
            parts += ["-a", _arg(action)]
        for category in categories:
            parts += ["-c", _arg(category)]
        return _adb_shell(" ".join(parts + extra_args))

    verb = COMPONENT_COMMANDS[comp_type]
    commands = [command(verb, action, categories) for action, categories in variants]
    notes = []
    if comp_type == 'receiver':
        protected = [action for action, _ in variants if action in PROTECTED_BROADCASTS]
        if protected:
            notes.append(f"Protected broadcast: only the system may send {', '.join(protected)}. adb shell gets "
                         "a SecurityException for it; run the command as root (for example on an emulator).")
            if len(protected) == len(variants):
                commands.append(command(verb, None, ()))
                notes.append("The last command sends no action, so adb can run it, but receivers that check the "
                             "action ignore it.")
    if comp_type == 'service':
        commands += [command('am start-foreground-service', action, categories) for action, categories in variants]
        notes.append("'am startservice' and Drozer's app.service.start fail while the app is in the background "
                     "(Android 8+): open the app first, or use 'am start-foreground-service'. A service that only "
                     "allows binding needs a client app.")
    if permission:
        notes.append(f"Needs {permission}. adb shell (uid 2000) holds some permissions apps can't get and lacks "
                     "others, and Drozer's agent holds only its own, so neither shows what another app can do.")
    unsent = [f"{e['name']} ({e['type']})" for e in extras if not EXTRA_TYPES.get(e["type"], (None,))[0]]
    if unsent:
        notes.append(f"adb can't send these extras: {', '.join(unsent)}. The PoC snippet shows where they go.")
    return commands, notes


# --------------------------------------------------------------------------
# Intent extras read in smali or DEX, Drozer commands and Kotlin proofs of concept
# --------------------------------------------------------------------------

# Value type of an extra -> (am option, test value), (Drozer --extra type, test value), Kotlin test value.
# None where that tool can't send the type.
EXTRA_TYPES = {
    'String':              (('--es', 'test'),        ('string', 'test'),  '"test"'),
    'CharSequence':        (('--es', 'test'),        ('string', 'test'),  '"test"'),
    'int':                 (('--ei', '1'),           ('integer', '1'),    '1'),
    'boolean':             (('--ez', 'true'),        ('boolean', 'true'), 'true'),
    'long':                (('--el', '1'),           ('long', '1'),       '1L'),
    'float':               (('--ef', '1.0'),         ('float', '1.0'),    '1.0f'),
    'double':              (('--ed', '1.0'),         ('double', '1.0'),   '1.0'),
    'short':               (None,                    ('short', '1'),      '1.toShort()'),
    'byte':                (None,                    ('byte', '1'),       '1.toByte()'),
    'char':                (None,                    ('char', 'a'),       "'a'"),
    'String[]':            (('--esa', 'test,test2'), None,                'arrayOf("test", "test2")'),
    'ArrayList<String>':   (('--esal', 'test,test2'), None,               'arrayListOf("test", "test2")'),
    'int[]':               (('--eia', '1,2'),        None,                'intArrayOf(1, 2)'),
    'ArrayList<Integer>':  (('--eial', '1,2'),       None,                'arrayListOf(1, 2)'),
    'long[]':              (('--ela', '1,2'),        None,                'longArrayOf(1L, 2L)'),
    'float[]':             (('--efa', '1.0,2.0'),    None,                'floatArrayOf(1.0f, 2.0f)'),
    'double[]':            (('--eda', '1.0,2.0'),    None,                'doubleArrayOf(1.0, 2.0)'),
    'byte[]':              (None,                    None,                'byteArrayOf(1, 2)'),
}
# What Intent.get<X>Extra() and Bundle.get<X>() return, by <X>.
_GETTER_TYPES = {
    'String': 'String', 'CharSequence': 'CharSequence', 'Int': 'int', 'Boolean': 'boolean', 'Long': 'long',
    'Float': 'float', 'Double': 'double', 'Short': 'short', 'Byte': 'byte', 'Char': 'char',
    'StringArray': 'String[]', 'StringArrayList': 'ArrayList<String>', 'IntArray': 'int[]',
    'IntegerArrayList': 'ArrayList<Integer>', 'LongArray': 'long[]', 'FloatArray': 'float[]',
    'DoubleArray': 'double[]', 'ByteArray': 'byte[]', 'Parcelable': 'Parcelable', 'ParcelableArray': 'Parcelable[]',
    'ParcelableArrayList': 'ArrayList<Parcelable>', 'Serializable': 'Serializable', 'Bundle': 'Bundle',
    'CharSequenceArray': 'CharSequence[]', 'CharSequenceArrayList': 'ArrayList<CharSequence>',
}
_INTENT_CLASSES = ('Landroid/content/Intent;', 'Landroidx/core/content/IntentCompat;')
_BUNDLE_CLASSES = ('Landroid/os/Bundle;', 'Landroid/os/BaseBundle;', 'Landroidx/core/os/BundleCompat;')
_GET_EXTRAS = ('Landroid/content/Intent;', 'getExtras')
_SMALI_CONST_STRING = re.compile(r'const-string(?:/jumbo)?\s+([vp]\d+),\s*"((?:[^"\\]|\\.)*)"')
_SMALI_INVOKE = re.compile(r'invoke-[\w-]+(?:/range)?\s+\{([^}]*)\},\s*(L[^;]+;)->([\w$]+)\(')
_SMALI_REGISTER = re.compile(r'\b[vp]\d+\b')
_SMALI_LABEL = re.compile(r'(?<![^\s{]):[\w$]+')
# Instructions that don't write their first register.
_SMALI_NO_WRITE = ('invoke', 'if-', 'goto', 'return', 'throw', 'iput', 'sput', 'aput', 'check-cast', 'monitor',
                   'fill-array-data', 'nop', 'filled-new-array')
_MAX_SMALI_SIZE = 16 << 20
_MAX_SMALI_FILES = 256
_MAX_VISITS = 32          # times each jump of a method is followed, on average, before giving up on it
_MAX_KEYS = 16            # strings a register can hold at one point, one per branch leading there
_MAX_WORK = 5_000_000     # steps to follow the code of one input: a few seconds, and far more than an app needs


class _OutOfWork(Exception):
    """The code takes more work to follow than any honest app's."""


class _Budget:
    """The work left for one input. Small crafted files can take hours: jumps, exception handlers and
    classes that share their data make the work grow with the square of the size."""

    def __init__(self, work=_MAX_WORK):
        self.left = work

    def spend(self, count):
        self.left -= count
        if self.left < 0:
            raise _OutOfWork


_OUT_OF_WORK_NOTE = "The app's code is too complex to follow completely: intent extras may be missing."


def _smali_string(text):
    """The value of a smali string literal's body."""
    def unescape(match):
        code = match.group(1)
        if code[0] == 'u' and len(code) == 5:
            return chr(int(code[1:], 16))
        return {'n': '\n', 't': '\t', 'r': '\r', 'b': '\b', 'f': '\f', '0': '\0'}.get(code, code)
    return _join_surrogates(re.sub(r'\\(u[0-9a-fA-F]{4}|.)', unescape, text))


def _join_surrogates(text):
    """text with each pair of UTF-16 surrogates as one character: smali and DEX write them apart."""
    return text.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'replace')


def _smali_registers(spec):
    """['v0', 'v1'] for '{v0, v1}' or '{v0 .. v1}'."""
    if '..' in spec:
        first, last = (part.strip() for part in spec.split('..', 1))
        if first[:1] == last[:1] and first[1:].isdigit() and last[1:].isdigit():
            return [f"{first[0]}{i}" for i in range(int(first[1:]), int(last[1:]) + 1)]
        return [first]
    return [r.strip() for r in spec.split(',') if r.strip()]


def _getter_type(owner, method, reads_extras):
    """The value type a getter call returns if it reads an extra, else None. reads_extras: Bundle getters count."""
    if owner in _INTENT_CLASSES:
        match = re.fullmatch(r'get(\w+)Extra', method)
    elif owner in _BUNDLE_CLASSES and reads_extras:
        match = re.fullmatch(r'get(\w+)', method)
    else:
        return None
    return _GETTER_TYPES.get(match.group(1)) if match else None


def _merge_strings(known, state):
    """The strings each register can hold where two paths meet: known itself if state adds none."""
    merged = known
    for register, values in state.items():
        both = known.get(register, frozenset()) | values
        if len(both) <= _MAX_KEYS and both != known.get(register):
            if merged is known:
                merged = dict(known)
            merged[register] = both
    return merged


def _extras_in_method(read, spend):
    """(key, value type, position) for each extra a method reads with a constant key, in code order.

    read(position) returns the instruction there, from smali or DEX, as (kind, operands, next
    positions, positions of the handlers of its exceptions). Position 0 is the method's start.
    The kinds that matter are 'const-string' (register, value), 'invoke' (registers, class, method)
    and 'write' (register), for anything else that writes one.

    Follows const-string values through registers along every path the code can take, so a key
    set before a branch is found, and one that only another branch sets isn't mixed up with it.
    Bundle getters count only in methods that call Intent.getExtras(), so saved instance state
    isn't mistaken for extras.

    spend(count) is called with the work done, and raises to stop it.
    """
    code = {}                    # position -> instruction
    states = {0: {}}             # position -> {register: strings it can hold there}
    pending, queued = [0], {0}
    steps = limit = 0
    while pending and steps <= limit:
        at = heapq.heappop(pending)
        queued.discard(at)
        if at not in code:
            code[at] = read(at)
            limit += _MAX_VISITS * (1 + len(code[at][2]) + len(code[at][3]))
        kind, operands, following, handlers = code[at]
        before = after = states[at]
        spend((1 + len(following) + len(handlers)) * (1 + len(before)))
        if kind == 'const-string':
            after = {**before, operands[0]: frozenset(operands[1:])}
        elif kind == 'write' and operands[0] in before:
            after = {register: values for register, values in before.items() if register != operands[0]}
        for state, targets in ((after, following), (before, handlers)):
            for target in targets:
                steps += 1
                known = states.get(target)
                merged = state if known is None else _merge_strings(known, state)
                if merged is not known:
                    states[target] = merged
                    if target not in queued:
                        queued.add(target)
                        heapq.heappush(pending, target)

    calls = [(at, *code[at][1]) for at in sorted(code) if code[at][0] == 'invoke']
    reads_extras = any(call[2:] == _GET_EXTRAS for call in calls)
    found = []
    for at, registers, owner, method in calls:
        value_type = _getter_type(owner, method, reads_extras)
        if value_type and len(registers) > 1:
            found += [(key, value_type, at) for key in sorted(states[at].get(registers[1], ()))]
    return found


def _smali_reader(lines, spend):
    """The read() that _extras_in_method() needs, for the lines of a smali method, and the line
    number of each position."""
    code, numbers, labels, tables, catches = [], [], {}, {}, []
    label = table = None
    annotation = False
    for number, line in lines:
        if line.startswith('.annotation'):
            annotation = True
        elif annotation:
            annotation = not line.startswith('.end annotation')
        elif line.startswith(('.packed-switch', '.sparse-switch')):
            table = tables.setdefault(label, [])
        elif line.startswith(('.end packed-switch', '.end sparse-switch')):
            table = None
        elif table is not None:
            table += _SMALI_LABEL.findall(line)
        elif line[0] == ':':
            label = line.split()[0]
            labels[label] = len(code)
        elif line.startswith('.catch') and '..' in line:
            catches.append(_SMALI_LABEL.findall(line))     # start, end, handler
        elif line[0] not in '.#':
            code.append(line)
            numbers.append(number)

    def positions(names):
        return [labels[name] for name in names if labels.get(name, len(code)) < len(code)]

    ranges = [(labels.get(start, 0), labels.get(end, 0), positions(handler))
              for start, end, *handler in catches]

    def read(at):
        spend(1 + len(ranges) // 8)
        line = code[at]
        opcode = line.split(None, 1)[0]
        following = [at + 1] if at + 1 < len(code) and not opcode.startswith(('goto', 'return', 'throw')) else []
        handlers = [target for start, end, targets in ranges if start <= at < end for target in targets]
        match = _SMALI_CONST_STRING.match(line)
        if match:
            return 'const-string', (match.group(1), _smali_string(match.group(2))), following, handlers
        match = _SMALI_INVOKE.match(line)
        if match:
            return 'invoke', (_smali_registers(match.group(1)), *match.group(2, 3)), following, handlers
        if opcode.startswith(('goto', 'if-', 'packed-switch', 'sparse-switch')):
            targets = _SMALI_LABEL.findall(line)[:1]
            if 'switch' in opcode:
                targets = tables.get(targets[0], []) if targets else []
            return None, (), following + positions(targets), handlers
        register = None if opcode.startswith(_SMALI_NO_WRITE) else _SMALI_REGISTER.search(line, len(opcode))
        return ('write', (register.group(),), following, handlers) if register else (None, (), following, handlers)
    return read, numbers


def extras_in_smali(text, budget=None):
    """(key, value type, line) of each Intent extra a smali file reads with a constant key."""
    spend = (budget or _Budget()).spend
    found, method = [], None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line.startswith('.method'):
            method = []
        elif line == '.end method' and method is not None:
            if any('Extra' in line for _, line in method):       # get<X>Extra() or getExtras()
                read, numbers = _smali_reader(method, spend)
                if numbers:            # else abstract or native
                    found += [(key, value_type, numbers[at])
                              for key, value_type, at in _extras_in_method(read, spend)]
            method = None
        elif method is not None and line:
            method.append((number, line))
    return found


class SmaliIndex:
    """Finds the smali of a class (and of its inner classes) in an apktool folder's smali* folders."""

    kind = 'smali'

    def __init__(self, folder):
        self.folder = Path(folder).resolve()
        self.dirs = sorted(d for d in self.folder.glob('smali*') if d.is_dir())
        self._cache = {}
        self._budget = _Budget()
        self._stopped = False

    def __bool__(self):
        return bool(self.dirs)

    def _files(self, class_name):
        parts = class_name.split('.')
        # Class names come from the manifest: keep them inside the smali folders.
        if any(not p or '/' in p or '\\' in p for p in parts):
            return []
        files = []
        for smali_dir in self.dirs:
            parent = smali_dir.joinpath(*parts[:-1])
            if not parent.is_dir() or smali_dir not in parent.resolve().parents and parent.resolve() != smali_dir:
                continue
            try:
                names = os.listdir(parent)
            except OSError:
                continue
            outer = parts[-1] + '.smali'
            files += [parent / outer] if outer in names else []
            files += sorted(parent / n for n in names if n.startswith(parts[-1] + '$') and n.endswith('.smali'))
        return files[:_MAX_SMALI_FILES]

    def load(self, class_names):
        """Nothing to do: each class has its own files, read when asked for."""

    def notes(self):
        return [_OUT_OF_WORK_NOTE] if self._stopped else []

    def extras(self, class_name):
        """[{name, type, source}] of the extras the class and its inner classes read, in file order."""
        if class_name not in self._cache:
            extras, seen = [], set()
            for path in self._files(class_name):
                real = path.resolve()
                if self.folder not in real.parents:
                    continue       # a link out of the folder
                try:
                    if real.stat().st_size > _MAX_SMALI_SIZE:
                        continue
                    text = real.read_text(encoding='utf-8', errors='replace')
                except OSError:
                    continue
                where = real.relative_to(self.folder).as_posix()
                try:
                    found = extras_in_smali(text, self._budget)
                except _OutOfWork:
                    self._stopped = True
                    break
                for key, value_type, line in found:
                    if (key, value_type) not in seen:
                        seen.add((key, value_type))
                        extras.append({"name": key, "type": value_type, "source": f"{where}:{line}"})
            self._cache[class_name] = extras
        return self._cache[class_name]


# DEX files: https://source.android.com/docs/core/runtime/dex-format
# and their instructions: https://source.android.com/docs/core/runtime/instruction-formats

DEX_NAME = re.compile(r'classes([2-9]|[1-9][0-9]{1,3})?\.dex')      # classes.dex, then classes2.dex...
_MAX_DEX_FILES = 256
_MAX_DEX_TOTAL = 1 << 30          # bytes of DEX read from one input
_MAX_DEX_IDS = 1 << 16            # types or methods in a DEX file: instructions refer to them with 16 bits
_MAX_DEX_STRING = 3 * 0xffff      # bytes of a string constant: 65535 characters in Java's class files
# Code units (2 bytes) an instruction takes, by opcode. 1 for the opcodes not listed.
_DEX_LENGTHS = [1] * 256
# Opcode -> bits of the register it writes: 4 or 8 in its first code unit, or 16 in the second one.
_DEX_WRITES = {}


def _dex_opcodes(first, last, length, writes=0):
    for opcode in range(first, last + 1):
        _DEX_LENGTHS[opcode] = length
        if writes:
            _DEX_WRITES[opcode] = writes


for _first in (0x01, 0x04, 0x07):              # move, move-wide, move-object
    _dex_opcodes(_first, _first, 1, 4)
    _dex_opcodes(_first + 1, _first + 1, 2, 8)
    _dex_opcodes(_first + 2, _first + 2, 3, 16)
for _opcodes in (
    (0x0a, 0x0d, 1, 8),                        # move-result*, move-exception
    (0x12, 0x12, 1, 4), (0x13, 0x13, 2, 8), (0x14, 0x14, 3, 8), (0x15, 0x16, 2, 8),      # const*
    (0x17, 0x17, 3, 8), (0x18, 0x18, 5, 8), (0x19, 0x19, 2, 8),                          # const-wide*
    (0x1a, 0x1a, 2), (0x1b, 0x1b, 3),          # const-string, const-string/jumbo
    (0x1c, 0x1c, 2, 8), (0x1f, 0x1f, 2),       # const-class, check-cast
    (0x20, 0x20, 2, 4), (0x21, 0x21, 1, 4),    # instance-of, array-length
    (0x22, 0x22, 2, 8), (0x23, 0x23, 2, 4),    # new-instance, new-array
    (0x24, 0x26, 3), (0x29, 0x29, 2), (0x2a, 0x2c, 3),     # filled-new-array*, fill-array-data, goto/*, *-switch
    (0x2d, 0x31, 2, 8), (0x32, 0x3d, 2),       # cmp*, if-*
    (0x44, 0x4a, 2, 8), (0x4b, 0x51, 2),       # aget*, aput*
    (0x52, 0x58, 2, 4), (0x59, 0x5f, 2),       # iget*, iput*
    (0x60, 0x66, 2, 8), (0x67, 0x6d, 2),       # sget*, sput*
    (0x6e, 0x72, 3), (0x74, 0x78, 3),          # invoke-*, invoke-*/range
    (0x7b, 0x8f, 1, 4), (0x90, 0xaf, 2, 8), (0xb0, 0xcf, 1, 4),       # arithmetic
    (0xd0, 0xd7, 2, 4), (0xd8, 0xe2, 2, 8),    # arithmetic with a literal
    (0xfa, 0xfb, 4), (0xfc, 0xfd, 3), (0xfe, 0xff, 2, 8),  # invoke-polymorphic*, invoke-custom*, const-method-*
):
    _dex_opcodes(*_opcodes)
_DEX_ENDS = {0x0e, 0x0f, 0x10, 0x11, 0x27}         # return*, throw


def _uleb128(data, at):
    """(value, offset after it) of an unsigned LEB128 number."""
    value = 0
    for shift in range(0, 35, 7):
        byte = data[at]
        at += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, at
    raise ValueError("bad LEB128 number")


def _signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def _mutf8(text):
    """text in the modified UTF-8 of DEX files, which encodes each UTF-16 surrogate on its own."""
    units = text.encode('utf-16-le', 'surrogatepass')
    return b''.join(chr(u).encode('utf-8', 'surrogatepass') for u, in struct.iter_unpack('<H', units))


def _from_mutf8(data):
    try:
        text = data.replace(b'\xc0\x80', b'\0').decode('utf-8', 'surrogatepass')
    except UnicodeDecodeError:
        return data.decode('utf-8', 'replace')
    return _join_surrogates(text)


# Class -> {name in the file: name} of its methods that read extras. Other names aren't even decoded.
_DEX_GETTERS = {owner: {f'get{x}Extra'.encode(): f'get{x}Extra' for x in _GETTER_TYPES} for owner in _INTENT_CLASSES}
_DEX_GETTERS.update({owner: {f'get{x}'.encode(): f'get{x}' for x in _GETTER_TYPES} for owner in _BUNDLE_CLASSES})
_DEX_GETTERS[_GET_EXTRAS[0]][_GET_EXTRAS[1].encode()] = _GET_EXTRAS[1]
_MAX_GETTER_NAME = max(len(name) for names in _DEX_GETTERS.values() for name in names)


class DexFile:
    """The parts of a DEX file needed to find the extras its classes read.

    Raises ValueError, IndexError or struct.error when the file is damaged, and _OutOfWork when
    budget, shared by all the files of an app, runs out.
    """

    def __init__(self, data, budget=None):
        if data[:4] != b'dex\n' or _u32(data, 40) != 0x12345678:
            raise ValueError("not a DEX file")
        if data[4:7] >= b'041':
            raise ValueError("DEX containers aren't supported")
        self.data = data
        self._spend = (budget or _Budget()).spend
        (self.strings, self.strings_at, types, types_at, _, _, _, _,
         methods, methods_at, classes, classes_at) = struct.unpack_from('<12I', data, 56)
        if max(types, methods, classes) > _MAX_DEX_IDS:
            raise ValueError("too many types, methods or classes")
        self.types = struct.unpack_from(f'<{types}I', data, types_at)       # string indexes, ascending
        view = memoryview(data)
        # Class type index -> offset of its fields and methods (0: it has none).
        self.classes = {record[0]: record[6]
                        for record in struct.iter_unpack('<8I', view[classes_at:classes_at + 32 * classes])}
        self.methods_at = methods_at
        self.getters = self._find_getters(view[methods_at:methods_at + 8 * methods])
        self._found = {}                       # code offset -> extras: methods can share their code

    def _raw_string(self, index, limit):
        """The first bytes of a string, up to limit."""
        if not 0 <= index < self.strings:
            raise ValueError("bad string index")
        _, start = _uleb128(self.data, _u32(self.data, self.strings_at + 4 * index))
        end = self.data.find(b'\0', start, start + limit)
        return self.data[start:start + limit if end < 0 else end]

    def string(self, index):
        raw = self._raw_string(index, _MAX_DEX_STRING + 1)
        self._spend(1 + len(raw) // 64)
        if len(raw) > _MAX_DEX_STRING:
            raise ValueError("string too long")
        return _from_mutf8(raw)

    def _first_string(self, raw):
        """Index of the first string not lower than raw. Strings are sorted, and modified UTF-8 keeps their order."""
        low, high = 0, self.strings
        while low < high:
            middle = (low + high) // 2
            if self._raw_string(middle, len(raw) + 1) < raw:
                low = middle + 1
            else:
                high = middle
        return low

    def _types_between(self, first, last):
        """Indexes of the types whose descriptors sort from first up to last, not included."""
        return range(bisect.bisect_left(self.types, self._first_string(first)),
                     bisect.bisect_left(self.types, self._first_string(last)))

    def _type(self, descriptor):
        raw = _mutf8(descriptor)
        return self._types_between(raw, raw + b'\0')

    def _find_getters(self, methods):
        """{method index: (class, name)} of the Intent and Bundle methods the file calls."""
        owners = {index: owner for owner in _DEX_GETTERS for index in self._type(owner)}
        getters = {}
        for index, (owner, _, name) in enumerate(struct.iter_unpack('<HHI', methods)):
            if owner in owners:
                name = _DEX_GETTERS[owners[owner]].get(self._raw_string(name, _MAX_GETTER_NAME + 1))
                if name:
                    getters[index] = (owners[owner], name)
        return getters

    def class_types(self, class_name):
        """Type indexes of a class and its inner classes defined here, the class first."""
        path = 'L' + class_name.replace('.', '/')
        inner = self._types_between(_mutf8(path + '$'), _mutf8(path + '%'))
        self._spend(40 + len(inner))
        return [t for t in (*self._type(path + ';'), *inner) if t in self.classes][:_MAX_SMALI_FILES]

    def descriptor(self, type_index):
        return self.string(self.types[type_index])

    def extras(self, type_index):
        """(key, value type, method name) of each extra a class reads with a constant key."""
        found = []
        if self.getters and self.classes[type_index]:
            for method, code in self._methods(self.classes[type_index]):
                if code not in self._found:
                    self._found[code] = self._extras_at(code)
                found += [(self.string(key), value_type, method) for key, value_type, _ in self._found[code]]
        return [(key, value_type, self.string(_u32(self.data, self.methods_at + 8 * method + 4)))
                for key, value_type, method in found]

    def _methods(self, at):
        """(method index, code offset) of the methods with code in a class_data_item."""
        counts = []
        for _ in range(4):                     # static and instance fields, direct and virtual methods
            count, at = _uleb128(self.data, at)
            if count > 0x10000:
                raise ValueError("bad class data")
            counts.append(count)
        self._spend(counts[0] + counts[1] + 5 * (counts[2] + counts[3]))       # classes can share their data
        for _ in range(2 * (counts[0] + counts[1])):
            _, at = _uleb128(self.data, at)
        for count in counts[2:]:
            method = 0
            for _ in range(count):
                step, at = _uleb128(self.data, at)
                _, at = _uleb128(self.data, at)
                code, at = _uleb128(self.data, at)
                method += step
                if code:
                    yield method, code

    def _extras_at(self, code_at):
        """What _extras_in_method() finds in a code_item, with string indexes as keys."""
        tries, size = _u16(self.data, code_at + 6), _u32(self.data, code_at + 12)
        if code_at + 16 + 2 * size > len(self.data):       # damaged: not work to take off the budget
            raise ValueError("bad code size")
        self._spend(1 + tries + size // 64)
        code = struct.unpack_from(f'<{size}H', self.data, code_at + 16)
        if self.getters.keys().isdisjoint(code):       # calls none of them: most methods stop here
            return []
        starts, ranges = self._exception_handlers(code_at + 16 + 2 * (size + size % 2), tries)

        def long_at(at):
            return code[at] | code[at + 1] << 16

        def jump(at):
            """An offset of 32 bits, as in goto/32 and *-switch."""
            return _signed(long_at(at), 32)

        def read(at):
            if not 0 <= at < size:
                raise ValueError("jump out of the method")
            opcode, high = code[at] & 0xff, code[at] >> 8
            following = [] if opcode in _DEX_ENDS else [at + _DEX_LENGTHS[opcode]]
            kind, operands = None, ()
            if opcode in (0x1a, 0x1b):                     # const-string, const-string/jumbo
                kind, operands = 'const-string', (high, code[at + 1] if opcode == 0x1a else long_at(at + 1))
            elif 0x6e <= opcode <= 0x78 and code[at + 1] in self.getters:          # invoke-*
                first = code[at + 2]
                if opcode >= 0x74:                         # /range {vC .. vN}
                    registers = range(first, first + high)
                else:                                      # up to 5 registers of 4 bits
                    registers = [first >> shift & 0xf for shift in (0, 4, 8, 12)] + [high & 0xf]
                    registers = registers[:high >> 4]
                kind, operands = 'invoke', (registers, *self.getters[code[at + 1]])
            elif opcode == 0x28:                           # goto
                following = [at + _signed(high, 8)]
            elif opcode == 0x29:                           # goto/16
                following = [at + _signed(code[at + 1], 16)]
            elif opcode == 0x2a:                           # goto/32
                following = [at + jump(at + 1)]
            elif 0x32 <= opcode <= 0x3d:                   # if-*
                following.append(at + _signed(code[at + 1], 16))
            elif opcode in (0x2b, 0x2c):                   # packed-switch (one key), sparse-switch (a key per target)
                table = at + jump(at + 1)
                if table < 0:
                    raise ValueError("bad switch table")
                count = code[table + 1]
                self._spend(count)
                targets = table + (4 if opcode == 0x2b else 2 + 2 * count)
                following += [at + jump(targets + 2 * i) for i in range(count)]
            elif opcode in _DEX_WRITES:
                bits = _DEX_WRITES[opcode]
                kind, operands = 'write', (code[at + 1] if bits == 16 else high if bits == 8 else high & 0xf,)
            block = bisect.bisect_right(starts, at) - 1
            handlers = ranges[block][1] if block >= 0 and at < ranges[block][0] else []
            return kind, operands, following, handlers

        return _extras_in_method(read, self._spend)

    def _exception_handlers(self, at, tries):
        """The starts of the try blocks, in order, and the (end, handler positions) of each."""
        lists_at = at + 8 * tries
        starts, ranges, lists = [], [], {}
        for start, count, offset in struct.iter_unpack('<IHH', self.data[at:lists_at]):
            if offset not in lists:            # blocks can share their handlers
                lists[offset] = self._handler_list(lists_at + offset)
            starts.append(start)
            ranges.append((start + count, lists[offset]))
        return starts, ranges

    def _handler_list(self, at):
        size, pos = _uleb128(self.data, at)
        size = _signed(size, 7 * (pos - at))   # it's a signed LEB128 number
        if abs(size) > len(self.data):
            raise ValueError("bad exception handlers")
        self._spend(abs(size))
        targets = []
        for _ in range(abs(size)):
            _, pos = _uleb128(self.data, pos)              # the exception's type
            target, pos = _uleb128(self.data, pos)
            targets.append(target)
        if size <= 0:                          # and one for any other exception
            targets.append(_uleb128(self.data, pos)[0])
        return targets


_DEX_ERRORS = (ValueError, IndexError, struct.error)


class DexIndex:
    """Finds the extras classes read in the classes*.dex files of an APK (or of an unzipped one).

    load() reads the files one by one, so that only one is in memory at a time.
    """

    kind = 'dex'

    def __init__(self, names, read_file):
        """names: the files next to the manifest; read_file(name) returns the bytes of one."""
        numbers = {name: int(match.group(1) or 1) for name in names if (match := DEX_NAME.fullmatch(name))}
        self.files = sorted(numbers, key=numbers.get)
        self.read_file = read_file
        self.unreadable, self.damaged, self.skipped = [], [], []
        self._extras = {}
        self._budget = _Budget()
        self._stopped = False

    def __bool__(self):
        """Whether there's a DEX file that can be read (as far as known before load())."""
        return len(self.unreadable) + len(self.skipped) < len(self.files)

    def load(self, class_names):
        """Read the extras of these classes from every DEX file."""
        self._extras = {name: [] for name in class_names}
        if not self._extras:
            return
        try:
            self._load()
        except _OutOfWork:
            self._stopped = True

    def _load(self):
        defined = set()      # classes already read: Android uses the first definition
        total = 0
        for number, file in enumerate(self.files):
            if number >= _MAX_DEX_FILES or total >= _MAX_DEX_TOTAL:
                self.skipped = self.files[number:]
                break
            try:
                data = self.read_file(file) or b''
                total += len(data)
                dex = DexFile(data, self._budget)
            except (*_DEX_ERRORS, ManifestError, OSError):
                self.unreadable.append(file)
                continue
            here = set()
            for class_name, extras in self._extras.items():
                try:
                    self._read(file, dex, class_name, extras, defined, here)
                except _DEX_ERRORS:
                    if file not in self.damaged:
                        self.damaged.append(file)
            defined |= here

    @staticmethod
    def _read(file, dex, class_name, extras, defined, here):
        seen = {(e["name"], e["type"]) for e in extras}
        for type_index in dex.class_types(class_name):
            descriptor = dex.descriptor(type_index)
            if descriptor in defined:
                continue
            here.add(descriptor)
            for key, value_type, method in dex.extras(type_index):
                if (key, value_type) not in seen:
                    seen.add((key, value_type))
                    where = f"{file}:{descriptor[1:-1].replace('/', '.')}.{method}"
                    extras.append({"name": key, "type": value_type, "source": where})

    def extras(self, class_name):
        """[{name, type, source}] of the extras the class and its inner classes read, in file order."""
        return self._extras[class_name]

    def notes(self):
        problems = ((self.unreadable, "couldn't be read"), (self.damaged, "has damaged code"),
                    (self.skipped, "wasn't read (too much code)"))
        notes = [f"{', '.join(files[:3])}{f' and {len(files) - 3} more' if len(files) > 3 else ''} {problem}: "
                 "intent extras may be missing." for files, problem in problems if files]
        return notes + ([_OUT_OF_WORK_NOTE] if self._stopped else [])


def _dz(value):
    """A value as one argument of a Drozer console command, which splits with shlex (# starts a comment)."""
    return value if _PLAIN_ARGUMENT.fullmatch(value) else shlex.quote(value)


DROZER_MODULES = {'activity': 'app.activity.start', 'activity-alias': 'app.activity.start',
                  'service': 'app.service.start', 'receiver': 'app.broadcast.send'}


def _drozer_extras(extras):
    parts = []
    for extra in extras:
        drozer = EXTRA_TYPES.get(extra["type"], (None, None, None))[1]
        if drozer:
            parts += ["--extra", drozer[0], _dz(extra["name"]), drozer[1]]
    return parts


def _drozer_component_commands(comp_type, variants, package_name, full_name, extras):
    commands = []
    for action, categories in variants:
        parts = ["run", DROZER_MODULES[comp_type], "--component", _dz(package_name), _dz(full_name)]
        if action:
            parts += ["--action", _dz(action)]
        if categories:
            parts += ["--category"] + [_dz(c) for c in categories]
        commands.append(" ".join(parts + _drozer_extras(extras)))
    return commands


def _drozer_provider_commands(authority, package_name):
    uri = f"content://{authority}/"
    target = f"data/data/{package_name}/shared_prefs/{package_name}_preferences.xml"
    return [
        f"run app.provider.query {_dz(uri)}",
        f"run app.provider.query {_dz(uri)} --selection \"'\"",
        f"run app.provider.query {_dz(uri)} --projection \"* FROM sqlite_master--\"",
        f"run app.provider.read {_dz(uri + '../' * 8 + target)}",
        f"run scanner.provider.injection -a {_dz(uri)}",
        f"run scanner.provider.traversal -a {_dz(uri)}",
    ]


def _kt(value):
    """A Kotlin string literal."""
    escaped = (value.replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$')
               .replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t'))
    escaped = re.sub(r'[\x00-\x1f\x7f-\x9f]', lambda c: f'\\u{ord(c.group()):04x}', escaped)
    return f'"{escaped}"'


def _visible(text):
    """text for a terminal, with control characters escaped: a name from a crafted app could hold
    escape sequences that change what the terminal shows."""
    return re.sub(r'[\x00-\x1f\x7f-\x9f]', lambda c: f'\\x{ord(c.group()):02x}', text)


def _comment(text):
    """Text for a // comment line: a line break from a crafted name would end the comment and inject code."""
    return re.sub(r'[\x00-\x1f\x7f\u2028\u2029]', ' ', text)


def _xml_attr(value):
    return html.escape(value, quote=True)


def _poc_manifest_lines(package_name, permissions, info):
    """Lines the PoC app's manifest needs: package visibility, and the permissions it can hold."""
    lines = [f'<queries><package android:name="{_xml_attr(package_name)}" /></queries>']
    for permission in _dedupe(p for p in permissions if p):
        details = info(permission) if info else {"protection": "unknown", "origin": "app"}
        protection, name = details["protection"], _xml_attr(permission)
        if protection == 'undeclared':
            lines.append(f'<permission android:name="{name}" android:protectionLevel="normal" />'
                         '  <!-- the app doesn\'t declare it: declare it first (permission squatting) -->')
            lines.append(f'<uses-permission android:name="{name}" />')
        elif protection == 'signature':
            who = "the system" if details["origin"] == 'system' else "apps signed with the same key"
            lines.append(f'<!-- {name}: only {who} can hold it, so this PoC can\'t reach the component -->')
        else:
            note = {'dangerous': '  <!-- then grant it at runtime -->',
                    'appop': '  <!-- then allow it in Settings -->'}.get(protection, '')
            lines.append(f'<uses-permission android:name="{name}" />{note}')
    return lines


_POC_CALLS = {
    'activity': ("start", "startActivity(intent)"),
    'activity-alias': ("start", "startActivity(intent)"),
    'service': ("start", "startService(intent)  // startForegroundService(intent) if the app is in the background"),
    'receiver': ("send a broadcast to", "sendBroadcast(intent)"),
}


def _poc_header(verb, full_name, manifest_lines, imports):
    lines = [f"// PoC: {verb} {_comment(full_name)} from another app. Kotlin, inside an Activity of the PoC app.",
             f"// Imports: {', '.join(imports)}",
             "// The PoC app's AndroidManifest.xml needs:"]
    return lines + [f"//   {_comment(line)}" for line in manifest_lines]


def _poc_component(comp_type, package_name, full_name, variants, extras, manifest_lines):
    verb, call = _POC_CALLS[comp_type]
    usable = [(a, c) for a, c in variants if not (comp_type == 'receiver' and a in PROTECTED_BROADCASTS)]
    action, categories = usable[0] if usable else (None, ())
    lines = _poc_header(verb, full_name, manifest_lines, ["android.content.Intent"])
    if not usable and variants[0][0]:
        lines.append(f"// {_comment(variants[0][0])} is a protected broadcast that only the system may send: "
                     "the intent below has no action.")
    lines += ["val intent = Intent().apply {", f"    setClassName({_kt(package_name)}, {_kt(full_name)})"]
    if action:
        lines.append(f"    action = {_kt(action)}")
    lines += [f"    addCategory({_kt(c)})" for c in categories]
    for extra in extras:
        value = EXTRA_TYPES.get(extra["type"], (None, None, None))[2]
        if value:
            lines.append(f"    putExtra({_kt(extra['name'])}, {value})")
        else:
            lines.append(f"    // putExtra({_kt(extra['name'])}, ...)  // a {extra['type']}: build one the app accepts")
    lines += ["}", call]
    return "\n".join(lines)


def _poc_provider(package_name, full_name, authorities, manifest_lines):
    lines = _poc_header("query", full_name, manifest_lines, ["android.net.Uri", "android.util.Log"])
    lines += [f"// Other authorities: {_comment(', '.join(authorities[1:]))}"] if len(authorities) > 1 else []
    lines += [
        f"val uri = Uri.parse({_kt(f'content://{authorities[0]}/')})",
        "contentResolver.query(uri, null, null, null, null)?.use { cursor ->",
        "    while (cursor.moveToNext()) {",
        "        val row = (0 until cursor.columnCount).joinToString {",
        "            \"${cursor.getColumnName(it)}=${runCatching { cursor.getString(it) }.getOrNull()}\"",
        "        }",
        "        Log.d(\"PoC\", row)",
        "    }",
        "}",
    ]
    return "\n".join(lines)


def _provider_entry(node, full_name, permission, permission_source, package_name, info=None):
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
    commands = [{**_provider_commands(a, package_name), "drozer": _drozer_provider_commands(a, package_name)}
                for a in authorities]
    entry["authorities"] = authorities
    if commands:
        # The first authority's original three commands stay at the top level for existing JSON consumers.
        entry.update({k: commands[0][k] for k in ("adb_command", "sqli_test", "lfi_test")})
    entry["commands"] = commands
    if path_perms:
        entry["path_permissions"] = path_perms
    notes = []
    needed = _dedupe(p for p in (read_permission, write_permission) if p)
    if needed and authorities:
        notes.append(f"Needs {' or '.join(needed)}. adb shell and Drozer's agent usually don't hold it, so these "
                     "commands fail with Permission Denial, and Drozer's scanners then report 'Not Vulnerable' "
                     "without having tested. A PoC app that requests the permission can, if its level allows "
                     "(see the PoC snippet).")
    entry["command_notes"] = notes
    if authorities:
        entry["poc_kotlin"] = _poc_provider(package_name, full_name, authorities,
                                            _poc_manifest_lines(package_name, [read_permission], info))
    return entry


def _component_entry(comp_type, node, full_name, permission, permission_source, package_name,
                     extras=None, info=None):
    commands, notes = _component_commands(comp_type, node, package_name, full_name, permission, extras or ())
    variants = _command_variants(comp_type, node)
    entry = {
        "type": comp_type, "name": full_name,
        "permission": permission,
        "permission_source": permission_source,
        "intent_filters": _intent_filters(node),
        # The first command stays in adb_command for existing JSON consumers.
        "adb_command": commands[0],
        "adb_commands": commands,
        "command_notes": notes,
    }
    if extras is not None:      # None: no smali or DEX to read them from
        entry["extras"] = extras
    entry["drozer_commands"] = _drozer_component_commands(comp_type, variants, package_name, full_name, extras or ())
    entry["poc_kotlin"] = _poc_component(comp_type, package_name, full_name, variants, extras or (),
                                         _poc_manifest_lines(package_name, [permission], info))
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
    """Review priority, protection, rule id and message for an exported component."""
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
    return {"review_priority": RULES[rule_id][0], "protection": weakest, "rule_id": rule_id, "message": message}


def is_sdk_component(name, package_name, prefixes=SDK_PREFIXES):
    """True for a component of a common SDK (see SDK_PREFIXES) that isn't in the app's own package."""
    return name.startswith(tuple(prefixes)) and not name.startswith(package_name + '.')


def _code_class(comp_type, node, full_name, package_name):
    """The class a component runs: an alias runs its target activity's."""
    if comp_type == 'activity-alias' and get_attr(node, 'targetActivity'):
        return resolve_class_name(get_attr(node, 'targetActivity'), package_name)
    return full_name


def _attack_surface(app_tag, package_name, sdk, lines, info, code=None):
    """An entry per exported component. code is the SmaliIndex or DexIndex to read their extras from, if any."""
    surface = []
    if app_tag is None:
        return surface
    app_permission = get_attr(app_tag, 'permission')
    exported = [(reason, *component) for component in _all_components(app_tag, package_name)
                if (reason := exported_reason(*component[:2], sdk)) is not None]
    if code:
        code.load(_dedupe(_code_class(*component, package_name) for _, *component in exported
                          if component[0] != 'provider'))
    for reason, comp_type, node, full_name in exported:
        permission, permission_source = effective_permission(node, app_permission)
        if comp_type == 'provider':
            entry = _provider_entry(node, full_name, permission, permission_source, package_name, info)
        else:
            extras = code.extras(_code_class(comp_type, node, full_name, package_name)) if code else None
            entry = _component_entry(comp_type, node, full_name, permission, permission_source, package_name,
                                     extras, info)

        launcher, launcher_only = (_launcher_kind(node) if comp_type in ('activity', 'activity-alias')
                                   else (False, False))
        assessment = _assess(entry, info, launcher_only)
        # Other apps can't enable a component (that takes a signature permission), but the app can.
        enabled = get_attr(node, 'enabled') != 'false'
        if not enabled:
            assessment["review_priority"] = _lower(assessment["review_priority"])
            assessment["message"] += " Disabled in the manifest: reachable only once the app enables it at runtime."
        fields = {"exported_reason": reason, "enabled": enabled, **assessment,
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
        "review_priority": entry["review_priority"],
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
    return sum(1 for node in app_tag.findall('provider') if get_attr(node, 'exported') is None)


# --------------------------------------------------------------------------
# Input: decoded or binary manifests, apktool folders, APKs and split-APK bundles
# --------------------------------------------------------------------------

AXML_MAGIC = b'\x03\x00\x08\x00'
MAX_ENTRY_SIZE = 64 << 20          # largest manifest, resource table or XML file read from an APK
MAX_NESTED_APK_SIZE = 1 << 30      # largest base APK read from an .apks or .xapk bundle
_MAX_JUNK = 1 << 20                # bytes of junk skipped between binary XML chunks before giving up

_CHUNK_STRING_POOL, _CHUNK_TABLE = 0x0001, 0x0002
_CHUNK_XML_END_NS, _CHUNK_XML_START, _CHUNK_XML_END, _CHUNK_XML_CDATA = 0x0101, 0x0102, 0x0103, 0x0104
_CHUNK_XML_RESOURCE_MAP, _CHUNK_PACKAGE, _CHUNK_TYPE = 0x0180, 0x0200, 0x0201
_NO_INDEX = 0xFFFFFFFF

_TYPE_NULL, _TYPE_REFERENCE, _TYPE_ATTRIBUTE, _TYPE_STRING, _TYPE_FLOAT = 0x00, 0x01, 0x02, 0x03, 0x04
_TYPE_DYNAMIC_REFERENCE, _TYPE_INT_DEC, _TYPE_INT_HEX, _TYPE_BOOLEAN = 0x07, 0x10, 0x11, 0x12

# Kinds of input, as shown in the report.
SOURCE_KINDS = {
    'xml': "decoded AndroidManifest.xml",
    'apktool': "apktool output folder",
    'binary-xml': "binary AndroidManifest.xml",
    'apk': "APK",
    'apks': "split APKs (.apks), base APK",
    'xapk': "XAPK, base APK",
    'bundle': "APK bundle, base APK",
}


def _u16(data, at):
    return struct.unpack_from('<H', data, at)[0]


def _u32(data, at):
    return struct.unpack_from('<I', data, at)[0]


class _StringPool:
    """A string pool chunk of a binary XML file or resource table. Strings are decoded when asked for."""

    def __init__(self, data, start):
        header_size = _u16(data, start + 2)
        count, _styles, flags, strings_start = struct.unpack_from('<IIII', data, start + 8)
        self.data = data
        self.utf8 = bool(flags & 0x100)
        self.offsets_at = start + header_size
        # A tampered header can claim more strings than the file holds.
        self.count = max(0, min(count, (len(data) - self.offsets_at) // 4))
        self.base = start + strings_start
        self.cache = {}

    def get(self, index):
        if index is None or not 0 <= index < self.count:
            return None
        if index not in self.cache:
            try:
                self.cache[index] = self._decode(self.base + _u32(self.data, self.offsets_at + 4 * index))
            except (struct.error, IndexError):
                self.cache[index] = None
        return self.cache[index]

    def _decode(self, at):
        if self.utf8:
            _, at = self._length(at, 1)      # length in UTF-16 units: not needed
            size, at = self._length(at, 1)
            return self.data[at:at + size].decode('utf-8', 'replace')
        size, at = self._length(at, 2)
        return self.data[at:at + 2 * size].decode('utf-16-le', 'replace')

    def _length(self, at, width):
        """A length of one unit, or two when the first unit's top bit is set."""
        read = (lambda i: self.data[i]) if width == 1 else (lambda i: _u16(self.data, i))
        high = 0x80 if width == 1 else 0x8000
        value = read(at)
        if value & high:
            return ((value & (high - 1)) << (8 * width)) | read(at + width), at + 2 * width
        return value, at + width


def _format_value(dtype, data, strings=None, name_of=None):
    """A typed resource value as text, the way apktool writes it."""
    if dtype == _TYPE_STRING:
        return strings.get(data) if strings is not None else None
    if dtype == _TYPE_BOOLEAN:
        return 'true' if data else 'false'
    if dtype == _TYPE_INT_DEC:
        return str(data - (1 << 32) if data & 0x80000000 else data)
    if dtype == _TYPE_INT_HEX:
        return f"0x{data:x}"
    if dtype in (_TYPE_REFERENCE, _TYPE_DYNAMIC_REFERENCE):
        if data == 0:
            return '@null'
        return (name_of(data) if name_of else None) or f"@0x{data:08x}"
    if dtype == _TYPE_ATTRIBUTE:
        return f"?0x{data:08x}"
    if dtype == _TYPE_FLOAT:
        return repr(struct.unpack('<f', struct.pack('<I', data))[0])
    if dtype == _TYPE_NULL:
        return ''
    if 0x1c <= dtype <= 0x1f:
        return f"#{data:08x}"
    return str(data)


def _protection_level_name(value):
    """'signature|privileged' for 0x12, as apktool writes it; None if a bit is unknown."""
    base = {0: 'normal', 1: 'dangerous', 2: 'signature', 3: 'signatureOrSystem', 4: 'internal'}.get(value & 0xf)
    names = [name for bit, name in PROTECTION_FLAGS if value & bit]
    known = sum(bit for bit, _ in PROTECTION_FLAGS if value & bit) | (value & 0xf)
    if base is None or known != value:
        return None
    return "|".join([base] + names)


def _axml_attribute_name(strings, resource_ids, ns_index, name_index):
    """The ElementTree name of a binary XML attribute ('{uri}name' or 'name'), or None to drop it.

    Android finds android: attributes by resource ID, so the ID wins over the name in the string
    pool, which obfuscators blank or change.
    """
    rid = resource_ids[name_index] if name_index < len(resource_ids) else None
    if rid in ANDROID_ATTRIBUTE_IDS:
        return ANDROID_NS + ANDROID_ATTRIBUTE_IDS[rid]
    name = strings.get(name_index)
    if rid is not None and rid >> 24 == 0x01:
        return ANDROID_NS + (name or f"attr_{rid:08x}")
    if not name:
        return None
    uri = strings.get(ns_index)
    return f"{{{uri}}}{name}" if uri else name


def decode_axml(data, name_of=None):
    """Decode a binary XML file (AXML), such as the AndroidManifest.xml inside an APK.

    Returns (root element, {element: line number in the original XML}), like the text parser.
    name_of maps a resource ID to '@type/name'; without it references stay as '@0x7f...'.
    The decoder follows what Android accepts rather than the format's rules, so manifests
    tampered with to break analysis tools still decode: bad header sizes, junk between chunks,
    string counts that don't match, and attribute names removed from the string pool.
    """
    if len(data) < 8:
        raise ManifestError("The binary XML file is too short")
    header_size = _u16(data, 2)
    pos = header_size if 8 <= header_size < len(data) else 8
    strings, resource_ids, junk = None, [], 0
    builder, lines, stack, finished = ET.TreeBuilder(), {}, [], False
    while pos + 8 <= len(data) and junk <= _MAX_JUNK:
        ctype, hsize, size = struct.unpack_from('<HHI', data, pos)
        if not 8 <= hsize <= size or pos + size > len(data):
            # Junk between chunks, or an end-namespace chunk with its size zeroed: step over it.
            step = 24 if ctype == _CHUNK_XML_END_NS and size < 8 else 1
            pos, junk = pos + step, junk + step
            continue
        try:
            if ctype == _CHUNK_STRING_POOL and strings is None:
                strings = _StringPool(data, pos)
            elif ctype == _CHUNK_XML_RESOURCE_MAP:
                count = (min(pos + size, len(data)) - pos - hsize) // 4
                resource_ids = list(struct.unpack_from(f'<{count}I', data, pos + hsize)) if count > 0 else []
            elif ctype == _CHUNK_XML_START and strings is not None and not finished:
                stack.append(_axml_start(data, pos, hsize, strings, resource_ids, name_of, builder, lines))
            elif ctype == _CHUNK_XML_END and stack:
                builder.end(stack.pop())
                finished = not stack
            elif ctype == _CHUNK_XML_CDATA and stack:
                builder.data(strings.get(_u32(data, pos + hsize)) or '')
        except struct.error:
            break   # a chunk cut short at the end of the file
        pos += size
    if strings is None or not lines:
        raise ManifestError("Not a valid binary XML file: no elements found")
    while stack:
        builder.end(stack.pop())
    return builder.close(), lines


def _axml_start(data, pos, hsize, strings, resource_ids, name_of, builder, lines):
    """Add a start-element chunk to the tree; returns its tag."""
    line = _u32(data, pos + 8)
    ext = pos + hsize
    _ns, name_index, attr_start, attr_size, attr_count = struct.unpack_from('<IIHHH', data, ext)
    tag = strings.get(name_index) or 'unknown'
    attr_size = max(attr_size, 20)
    attrs = {}
    for i in range(attr_count):
        at = ext + attr_start + i * attr_size
        if at + 20 > len(data):
            break
        ns_index, a_name, raw, _size, _res0, dtype, value = struct.unpack_from('<IIIHBBI', data, at)
        key = _axml_attribute_name(strings, resource_ids, ns_index, a_name)
        if key is None:
            continue
        text = _format_value(dtype, value, strings, name_of)
        if text is None:
            text = strings.get(raw) or ''
        if key == ANDROID_NS + 'launchMode' and dtype in (_TYPE_INT_DEC, _TYPE_INT_HEX):
            text = LAUNCH_MODES.get(value, text)
        elif key == ANDROID_NS + 'protectionLevel' and dtype in (_TYPE_INT_DEC, _TYPE_INT_HEX):
            text = _protection_level_name(value) or text
        attrs.setdefault(key, text)
    element = builder.start(tag, attrs)
    lines[element] = line
    return tag


def _read_type_chunk(data, at, hsize):
    """(type id, is the default configuration, [(entry index, entry offset)]) of a resource type chunk."""
    type_id, flags = data[at + 8], data[at + 9]
    count, entries_start = struct.unpack_from('<II', data, at + 12)
    config_size = _u32(data, at + 20)
    default = not any(data[at + 24:at + 20 + config_size])
    offsets_at = at + hsize
    # A tampered count can claim more entries than the chunk holds.
    count = min(count, max(0, (len(data) - offsets_at) // (2 if flags & 0x02 and not flags & 0x01 else 4)))
    if flags & 0x01:                       # sparse: (index, offset / 4) pairs
        pairs = [(_u16(data, offsets_at + 4 * i), _u16(data, offsets_at + 4 * i + 2) * 4) for i in range(count)]
    elif flags & 0x02:                     # 16-bit offsets / 4, 0xffff for no entry
        pairs = [(i, o * 4) for i in range(count) for o in [_u16(data, offsets_at + 2 * i)] if o != 0xFFFF]
    else:
        pairs = [(i, o) for i in range(count) for o in [_u32(data, offsets_at + 4 * i)] if o != _NO_INDEX]
    return type_id, default, [(index, at + entries_start + offset) for index, offset in pairs]


class ResourceTable:
    """What the analysis needs from resources.arsc: the name of each resource ID and its value
    in the default configuration (or the first one found)."""

    def __init__(self, data):
        if len(data) < 12 or _u16(data, 0) != _CHUNK_TABLE:
            raise ValueError("not a resource table")
        self.strings, self.names, self.ids, self.values = None, {}, {}, {}
        pos, end = _u16(data, 2), min(_u32(data, 4), len(data))
        while pos + 8 <= end:
            ctype, hsize, size = struct.unpack_from('<HHI', data, pos)
            if size < 8:
                break
            if ctype == _CHUNK_STRING_POOL and self.strings is None:
                self.strings = _StringPool(data, pos)
            elif ctype == _CHUNK_PACKAGE:
                self._read_package(data, pos, hsize, min(pos + size, end))
            pos += size

    def _read_package(self, data, start, hsize, end):
        package_id = _u32(data, start + 8) or 0x7f    # 0 in shared libraries
        type_names = _StringPool(data, start + _u32(data, start + 268))
        key_names = _StringPool(data, start + _u32(data, start + 276))
        type_offset = _u32(data, start + 284) if hsize >= 288 else 0
        pos = start + hsize
        while pos + 8 <= end:
            ctype, chsize, size = struct.unpack_from('<HHI', data, pos)
            if size < 8:
                break
            if ctype == _CHUNK_TYPE:
                try:
                    type_id, default, entries = _read_type_chunk(data, pos, chsize)
                    type_name = type_names.get(type_id - 1 - type_offset)
                    for index, at in entries:
                        self._read_entry(data, at, (package_id << 24) | (type_id << 16) | index,
                                         type_name, key_names, default)
                except (struct.error, IndexError):
                    pass
            pos += size

    def _read_entry(self, data, at, rid, type_name, key_names, default):
        size, flags = struct.unpack_from('<HH', data, at)
        if flags & 0x0008:     # compact entry: key in the size field, value type in the high byte of flags
            key, value = size, (flags >> 8, _u32(data, at + 4))
        else:
            key = _u32(data, at + 4)
            # Complex (map) entries, such as styles and arrays, have no single value.
            value = None if flags & 0x0001 else (data[at + size + 3], _u32(data, at + size + 4))
        name = key_names.get(key)
        if rid not in self.names and type_name and name:
            self.names[rid] = (type_name, name)
            self.ids.setdefault((type_name, name), rid)
        if value is not None and (default or rid not in self.values):
            self.values[rid] = value

    def name(self, rid):
        """'@type/name' for a resource ID, or None."""
        if rid >> 24 == 0:
            rid |= 0x7f000000
        found = self.names.get(rid)
        return f"@{found[0]}/{found[1]}" if found else None

    def resolve(self, ref):
        """The value of '@type/name' or '@0x7f...' as text, following references; None if unknown."""
        if ref.startswith('@0x'):
            try:
                rid = int(ref[1:], 16)
            except ValueError:
                return None
        else:
            parsed = _parse_ref(ref)
            rid = self.ids.get(parsed) if parsed else None
        for _ in range(8):
            if rid is None or rid not in self.values:
                return None
            dtype, data = self.values[rid]
            if dtype not in (_TYPE_REFERENCE, _TYPE_DYNAMIC_REFERENCE):
                return _format_value(dtype, data, self.strings, self.name)
            rid = data
        return None


_REFERENCE = re.compile(r'@\+?(?:([\w.]+):)?([\w-]+)/(.+)')


def _parse_ref(ref, wanted_type=None):
    """('type', 'name') for an app resource reference such as '@xml/config', else None."""
    match = _REFERENCE.fullmatch(ref.strip()) if ref else None
    if not match or match.group(1) == 'android' or (wanted_type and match.group(2) != wanted_type):
        return None
    return match.group(2), match.group(3)


def _unescape_resource_string(text):
    """A <string> as apktool writes it, without its escapes and surrounding quotes."""
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    return re.sub(r'\\(.)', lambda m: {'n': '\n', 't': '\t'}.get(m.group(1), m.group(1)), text)


class _FolderResources:
    """Resources of an apktool output folder: res/values/*.xml and res/xml/*.xml."""

    VALUE_TYPES = ('string', 'bool', 'integer')

    def __init__(self, res_dir):
        self.res_dir = Path(res_dir)
        self._values = None

    def _load_values(self):
        values = {}
        for path in sorted((self.res_dir / 'values').glob('*.xml')):
            try:
                root, _ = _parse_bytes(path.read_bytes(), str(path))
            except (OSError, ManifestError):
                continue
            for item in root:
                name = item.get('name')
                rtype = item.get('type') if item.tag == 'item' else item.tag
                if name and rtype in self.VALUE_TYPES:
                    text = ''.join(item.itertext())
                    values.setdefault((rtype, name), _unescape_resource_string(text) if rtype == 'string' else text.strip())
        return values

    def value(self, ref):
        if self._values is None:
            self._values = self._load_values()
        for _ in range(8):
            parsed = _parse_ref(ref)
            if parsed is None or parsed not in self._values:
                return None
            ref = self._values[parsed]
            if not ref.startswith('@'):
                return ref
        return None

    def xml(self, ref):
        """(root, lines, path) of an @xml/ resource, or None."""
        parsed = _parse_ref(ref, 'xml')
        path = self.res_dir / 'xml' / f"{parsed[1]}.xml" if parsed else None
        if path is None or not path.is_file():
            return None
        try:
            root, lines = _parse_bytes(path.read_bytes(), str(path))
        except (OSError, ManifestError):
            return None
        return root, lines, str(path)


class _TableResources:
    """Resources of an APK (or an unzipped one): values from resources.arsc, files read with read_file."""

    def __init__(self, table, read_file, where):
        self.table, self.read_file, self.where = table, read_file, where

    def value(self, ref):
        return self.table.resolve(ref)

    def xml(self, ref):
        path = self.table.resolve(ref) if _parse_ref(ref, 'xml') or ref.startswith('@0x') else None
        if not path or not path.endswith('.xml'):
            return None
        try:
            data = self.read_file(path)
            if data is None:
                return None
            root, lines = _parse_bytes(data, path, self.table.name)
        except ManifestError:
            return None
        return root, lines, self.where(path)


class Source:
    """A manifest ready for analysis: its root element, line numbers, and the resources it points to."""

    def __init__(self, root, lines, path, kind, resources=None, apktool_yml=None, notes=(), closer=None, code=None):
        self.root, self.lines, self.path, self.kind = root, lines, path, kind
        self.resources, self.apktool_yml, self.notes = resources, apktool_yml, list(notes)
        self.code = code          # SmaliIndex or DexIndex
        self._closer = closer

    def close(self):
        if self._closer is not None:
            self._closer()
            self._closer = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _qname(name):
    """expat's 'uri}local' -> ElementTree's '{uri}local'."""
    return '{' + name if '}' in name else name


def _parse_xml_text(data):
    """Parse text XML; returns (root element, {element: line number})."""
    builder, lines = ET.TreeBuilder(), {}
    parser = expat.ParserCreate(namespace_separator='}')
    parser.buffer_text = True

    def start(tag, attrs):
        element = builder.start(_qname(tag), {_qname(k): v for k, v in attrs.items()})
        lines[element] = parser.CurrentLineNumber

    parser.StartElementHandler = start
    parser.EndElementHandler = lambda tag: builder.end(_qname(tag))
    parser.CharacterDataHandler = builder.data
    parser.Parse(data, True)
    return builder.close(), lines


def _looks_like_text_xml(data):
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):     # UTF-16 byte order mark
        return True
    return data.lstrip(b'\xef\xbb\xbf \t\r\n')[:1] == b'<'


def _parse_bytes(data, where, name_of=None, binary=None):
    """Parse a text or binary XML file; returns (root element, {element: line number})."""
    if binary is None:
        binary = data[:4] == AXML_MAGIC
    if not binary:
        try:
            return _parse_xml_text(data)
        except expat.ExpatError:
            if _looks_like_text_xml(data):
                raise ManifestError(f"Not a valid XML file: {where}") from None
            # Not text: maybe binary XML whose header was tampered with.
    try:
        return decode_axml(data, name_of)
    except (struct.error, IndexError, ValueError) as e:
        raise ManifestError(f"Can't decode the binary XML in {where}: {e}") from None
    except ManifestError:
        if binary:
            raise
        raise ManifestError(f"Not a valid XML file: {where}") from None


def _zip_read(fp, info, limit=MAX_ENTRY_SIZE):
    """The bytes of a ZIP entry, read the way Android reads them.

    Android uses only the central directory, and treats any compression method other than
    deflate as stored; tampered APKs rely on both to break other ZIP readers. The local header
    is read only to find where the data starts.
    """
    fp.seek(info.header_offset)
    local = fp.read(30)
    if len(local) != 30 or local[:4] != b'PK\x03\x04':
        raise ManifestError(f"Can't read {info.filename} from the archive: bad local header")
    name_len, extra_len = struct.unpack('<HH', local[26:30])
    fp.seek(info.header_offset + 30 + name_len + extra_len)
    if info.compress_type == zipfile.ZIP_DEFLATED:
        start = fp.tell()
        try:
            inflater = zlib.decompressobj(-15)
            data = inflater.decompress(fp.read(min(info.compress_size, 2 * limit)), limit + 1)
        except zlib.error:
            data = None     # not really deflated: read it as stored below
            fp.seek(start)
        if data is not None:
            if len(data) > limit:
                raise ManifestError(f"{info.filename} is larger than {limit >> 20} MiB")
            return data
    data = fp.read(min(info.file_size or info.compress_size, limit + 1))
    if len(data) > limit:
        raise ManifestError(f"{info.filename} is larger than {limit >> 20} MiB")
    return data


def _zip_entries(fp, where):
    try:
        archive = zipfile.ZipFile(fp)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, OSError):
        raise ManifestError(f"Not a valid APK or ZIP file: {where}") from None
    entries = {}
    for info in archive.infolist():
        entries.setdefault(info.filename, info)
    return entries


def _base_apk_name(fp, entries):
    """The base APK in an .apks or .xapk bundle, or None."""
    apks = [name for name in entries if name.lower().endswith('.apk')]
    for wanted in ('base.apk', 'base-master.apk'):
        for name in apks:
            if name.rsplit('/', 1)[-1] == wanted:
                return name
    if 'manifest.json' in entries:      # XAPK
        try:
            meta = json.loads(_zip_read(fp, entries['manifest.json'], 1 << 20))
        except (ValueError, ManifestError):
            meta = {}
        meta = meta if isinstance(meta, dict) else {}
        for split in meta.get('split_apks') or []:
            if isinstance(split, dict) and split.get('id') == 'base' and split.get('file') in entries:
                return split['file']
        if f"{meta.get('package_name')}.apk" in entries:
            return f"{meta.get('package_name')}.apk"
    whole = [name for name in apks if not re.search(r'(^|/)(split_|config\.)', name)]
    if len(whole) == 1:
        return whole[0]
    return apks[0] if len(apks) == 1 else None


def _load_apk(fp, entries, where, kind, closer):
    notes, table = [], None
    if 'resources.arsc' in entries:
        try:
            table = ResourceTable(_zip_read(fp, entries['resources.arsc']))
        except (ValueError, struct.error, IndexError, ManifestError):
            notes.append("resources.arsc couldn't be read: resource references are shown as IDs.")

    def read_file(name):
        return _zip_read(fp, entries[name]) if name in entries else None

    data = read_file('AndroidManifest.xml')
    root, lines = _parse_bytes(data, f"{where}!/AndroidManifest.xml", table.name if table else None,
                               binary=not data.lstrip()[:1] == b'<')
    resources = _TableResources(table, read_file, lambda path: f"{where}!/{path}") if table else None
    return Source(root, lines, where, kind, resources, notes=notes, closer=closer, code=DexIndex(entries, read_file))


def _load_archive(path):
    try:
        fp = open(path, 'rb')
    except OSError as e:
        raise ManifestError(f"Can't read {path}: {e.strerror or e}") from None
    try:
        entries = _zip_entries(fp, path)
        if 'AndroidManifest.xml' in entries:
            return _load_apk(fp, entries, str(path), 'apk', fp.close)
        if 'base/manifest/AndroidManifest.xml' in entries:
            raise ManifestError(f"{path} is an Android App Bundle (.aab), whose manifest is stored as protobuf. "
                               "Build APKs from it with bundletool, or pass an APK.")
        base = _base_apk_name(fp, entries)
        if base is None:
            raise ManifestError(f"No AndroidManifest.xml or base APK found in {path}")
        inner = io.BytesIO(_zip_read(fp, entries[base], MAX_NESTED_APK_SIZE))
        inner_entries = _zip_entries(inner, f"{path}!/{base}")
        if 'AndroidManifest.xml' not in inner_entries:
            raise ManifestError(f"No AndroidManifest.xml in {path}!/{base}")
        kind = {'.apks': 'apks', '.xapk': 'xapk'}.get(Path(path).suffix.lower(), 'bundle')
        fp.close()
        return _load_apk(inner, inner_entries, f"{path}!/{base}", kind, None)
    except BaseException:
        fp.close()
        raise


def _folder_file_reader(folder):
    """Read files below folder only: paths in resources.arsc come from the APK and can't be trusted."""
    folder = Path(folder).resolve()

    def read(name):
        path = (folder / name).resolve()
        if folder not in path.parents or not path.is_file() or path.stat().st_size > MAX_ENTRY_SIZE:
            return None
        return path.read_bytes()
    return read


def _load_file(manifest_path, data):
    folder = manifest_path.parent
    binary = data[:4] == AXML_MAGIC
    resources, notes, table = None, [], None
    if binary and (folder / 'resources.arsc').is_file():      # an unzipped APK
        try:
            table = ResourceTable((folder / 'resources.arsc').read_bytes())
            resources = _TableResources(table, _folder_file_reader(folder), lambda path: str(folder / path))
        except (ValueError, struct.error, IndexError, OSError):
            notes.append("resources.arsc couldn't be read: resource references are shown as IDs.")
    elif not binary and (folder / 'res').is_dir():
        resources = _FolderResources(folder / 'res')
    root, lines = _parse_bytes(data, str(manifest_path), table.name if table else None, binary)
    binary = binary or not _looks_like_text_xml(data)
    apktool_yml = folder / 'apktool.yml'
    if binary:
        kind = 'binary-xml'
    else:
        kind = 'apktool' if apktool_yml.is_file() else 'xml'
    code = None if binary else SmaliIndex(folder)
    if not code:         # an unzipped APK, or apktool -s, which leaves the DEX files as they are
        code = DexIndex([f.name for f in folder.glob('classes*.dex')], _folder_file_reader(folder))
    return Source(root, lines, str(manifest_path), kind, resources,
                  apktool_yml=None if binary else apktool_yml, notes=notes, code=code)


def load_manifest(path):
    """Read the manifest at path, which can be a decoded or binary AndroidManifest.xml, an apktool
    output folder, an APK, or an .apks or .xapk bundle (its base APK is read).

    Returns a Source; close() it, or use it in a with block. Raises ManifestError.
    """
    p = Path(path)
    if p.is_dir():
        manifest = p / 'AndroidManifest.xml'
        if not manifest.is_file():
            raise ManifestError(f"No AndroidManifest.xml in the folder {path}")
        p = manifest
    try:
        with open(p, 'rb') as f:
            head = f.read(4)
            if head[:2] != b'PK':
                return _load_file(p, head + f.read())
    except FileNotFoundError:
        raise ManifestError(f"File not found: {path}") from None
    except OSError as e:
        raise ManifestError(f"Can't read {path}: {e.strerror or e}") from None
    return _load_archive(p)


_RESOLVED_TYPES = ('bool', 'string', 'integer')


def _resolve_attributes(root, resources):
    """Replace @bool/, @string/ and @integer/ references in android: attributes by their values,
    as Android does when it reads the manifest (android:resource keeps its reference)."""
    if resources is None:
        return
    for element in root.iter():
        for key, value in list(element.attrib.items()):
            if not key.startswith(ANDROID_NS) or key == ANDROID_NS + 'resource' or not value.startswith('@'):
                continue
            parsed = _parse_ref(value)
            if parsed and parsed[0] in _RESOLVED_TYPES:
                resolved = resources.value(value)
                if resolved is not None:
                    element.set(key, resolved)


def analyze(manifest_path, min_sdk=None, target_sdk=None, *, types=None, only_unprotected=False,
            exclude_prefixes=(), include_sdk=False):
    """Analyze an app's manifest and return the findings.

    manifest_path is anything load_manifest() reads: a decoded or binary AndroidManifest.xml,
    an apktool output folder, an APK, or an .apks or .xapk bundle. min_sdk and target_sdk
    override the SDK levels found in the manifest or apktool.yml. The other arguments filter
    the attack surface as the command-line options of the same names do; components of common
    SDKs are left out unless include_sdk is true. Raises ManifestError if the input can't be read.
    """
    with load_manifest(manifest_path) as source:
        return _analyze_source(source, manifest_path, min_sdk, target_sdk, types=types,
                               only_unprotected=only_unprotected, exclude_prefixes=exclude_prefixes,
                               include_sdk=include_sdk)


def _analyze_source(source, manifest_path, min_sdk, target_sdk, *, types, only_unprotected,
                    exclude_prefixes, include_sdk):
    root, lines, resources = source.root, source.lines, source.resources
    _resolve_attributes(root, resources)
    package_name = root.get('package') or "unknown.package"
    app_tag = root.find('application')
    sdk = read_sdk_levels(root, manifest_path, min_sdk, target_sdk, apktool_yml=source.apktool_yml)
    target = _effective_target_sdk(sdk)
    dangerous, special, max_sdk = _requested_permissions(root)
    declared, trees, declared_list = _declared_permissions(root, lines)
    info = _permission_lookup(declared, trees)

    surface = _attack_surface(app_tag, package_name, sdk, lines, info, source.code)
    surface, hidden = _filter_surface(surface, types, only_unprotected, exclude_prefixes, include_sdk)
    surface.sort(key=_priority_rank)

    flags = _app_flags(root, app_tag)
    app_line = lines.get(app_tag) if app_tag is not None else None
    findings = _flag_findings(flags, package_name, lines.get(root), app_line, target)
    network, config_read = _network_findings(flags, target, resources, app_line, flags.get("debuggable") is True)
    if config_read:
        # The config's own findings replace the general advice to review it.
        findings = [f for f in findings if f["rule_id"] != 'network-security-config']
    findings += network
    findings += _secret_findings(root, resources, lines)
    findings += _app_link_findings(app_tag, package_name, lines)
    findings += _task_findings(app_tag, package_name, sdk, lines)
    findings += _capability_findings(root, app_tag, package_name, lines)
    findings += _file_provider_findings(app_tag, package_name, resources)
    findings += [_component_finding(e) for e in surface]
    findings.sort(key=_priority_rank)

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "AndroidManifestExplorer", "version": __version__},
        "package": package_name,
        "app_version": _app_version(root, source.apktool_yml),
        "input": {"kind": source.kind, "resources": resources is not None,
                  **{kind: bool(source.code) and source.code.kind == kind for kind in ('smali', 'dex')}},
        "sdk": sdk,
        "app_flags": flags,
        "dangerous_permissions": dangerous,
        "special_permissions": special,
        "permission_max_sdk": max_sdk,
        "permissions": {"requested": _all_requested_permissions(root), "declared": declared_list,
                        "used": _used_permissions(surface, info)},
        "summary": {
            "components": len(surface),
            **{s: sum(1 for f in findings if f["review_priority"] == s) for s in PRIORITIES},
            "hidden": hidden,
        },
        "findings": findings,
        "attack_surface": surface,
        # The file the findings' lines refer to (the manifest itself for a folder), and what to show.
        "_manifest_path": source.path if '!/' not in source.path else str(manifest_path),
        "_source": source.path,
        "_notes": source.notes + source.code.notes(),
        "_providers_unknown_export": _providers_with_unknown_export(app_tag, sdk),
    }


# --------------------------------------------------------------------------
# Release diff
# --------------------------------------------------------------------------

# Component fields compared between releases.
DIFF_FIELDS = ("review_priority", "protection", "permission", "readPermission", "writePermission",
               "exported_reason", "enabled")


def _finding_key(finding):
    """What identifies a finding across releases: its rule and what it concerns (not its line or wording)."""
    where = finding.get("component") or finding.get("flag") or finding.get("subject") or ""
    value = finding.get("value") if "subject" in finding else None
    return (finding["rule_id"], where, json.dumps(value, sort_keys=True))


def _brief(entry):
    return {k: entry.get(k) for k in ("type", "name", "review_priority", "rule_id", "message", "protection",
                                        "exported_reason")}


def _added_removed(old, new):
    return {"added": [x for x in new if x not in old], "removed": [x for x in old if x not in new]}


def diff_results(old, new):
    """What changed from an older release's analyze() result to a newer one's.

    Components are compared by class name, deep links by component and URI, findings by rule and
    what they concern. Returns a dict that format_report() and render_diff() take.
    """
    old_surface = {e["name"]: e for e in old["attack_surface"]}
    new_surface = {e["name"]: e for e in new["attack_surface"]}
    changed = []
    for name, entry in new_surface.items():
        if name in old_surface:
            changes = {f: [old_surface[name].get(f), entry.get(f)] for f in DIFF_FIELDS
                       if old_surface[name].get(f) != entry.get(f)}
            if changes:
                changed.append({**_brief(entry), "changes": changes})

    def links(result):
        return [{"component": e["name"], "uri": d["uri"]} for e in result["attack_surface"]
                for d in e.get("deep_links", []) if d.get("uri")]

    def permissions(result, key):
        return (result.get("permissions") or {}).get(key, [])

    old_declared = {d["name"]: d["protectionLevel"] for d in permissions(old, "declared")}
    new_declared = {d["name"]: d["protectionLevel"] for d in permissions(new, "declared")}
    old_findings = {_finding_key(f): f for f in old["findings"]}
    new_findings = {_finding_key(f): f for f in new["findings"]}
    added_findings = [f for k, f in new_findings.items() if k not in old_findings]
    flags = {k: [old["app_flags"].get(k), new["app_flags"].get(k)]
             for k in _dedupe(list(old["app_flags"]) + list(new["app_flags"]))
             if old["app_flags"].get(k) != new["app_flags"].get(k)}
    sdk = {k: [old["sdk"].get(k), new["sdk"].get(k)] for k in ("minSdkVersion", "targetSdkVersion")
           if old["sdk"].get(k) != new["sdk"].get(k)}

    components = {
        "added": sorted((_brief(e) for n, e in new_surface.items() if n not in old_surface), key=_priority_rank),
        "removed": sorted((_brief(e) for n, e in old_surface.items() if n not in new_surface), key=_priority_rank),
        "changed": sorted(changed, key=_priority_rank),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "AndroidManifestExplorer", "version": __version__},
        "kind": "diff",
        "old": {"package": old["package"], "app_version": old.get("app_version")},
        "new": {"package": new["package"], "app_version": new.get("app_version")},
        "summary": {
            "components_added": len(components["added"]),
            "components_removed": len(components["removed"]),
            "components_changed": len(components["changed"]),
            "findings_added": {s: sum(1 for f in added_findings if f["review_priority"] == s) for s in PRIORITIES},
            "findings_removed": len(old_findings) - len(set(old_findings) & set(new_findings)),
        },
        "components": components,
        "deep_links": _added_removed(links(old), links(new)),
        "permissions": {
            "requested": _added_removed(permissions(old, "requested"), permissions(new, "requested")),
            "declared": {
                "added": [{"name": n, "protectionLevel": lvl} for n, lvl in new_declared.items() if n not in old_declared],
                "removed": [{"name": n, "protectionLevel": lvl} for n, lvl in old_declared.items() if n not in new_declared],
                "changed": [{"name": n, "protectionLevel": [old_declared[n], lvl]} for n, lvl in new_declared.items()
                            if n in old_declared and old_declared[n] != lvl],
            },
        },
        "app_flags": flags,
        "sdk": sdk,
        "findings": {"added": sorted(added_findings, key=_priority_rank),
                     "removed": [f for k, f in old_findings.items() if k not in new_findings]},
        "_manifest_path": new.get("_manifest_path"),
        "_source": new.get("_source"),
        "_old_source": old.get("_source"),
    }


def is_diff(result):
    return isinstance(result, dict) and result.get("kind") == "diff"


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


# SARIF levels for the review priorities. There is no numeric security-severity: the findings are
# observations to validate, not scored vulnerabilities. The review-priority property keeps the three levels.
_SARIF_LEVELS = {'review': 'warning', 'caution': 'note', 'info': 'note'}


def _artifact_uri(manifest_path):
    path = Path(manifest_path)
    return path.as_uri() if path.is_absolute() else path.as_posix()


def _finding_where(finding):
    """Where a finding is, for a report: the component, the flag and its value, or its subject."""
    if finding.get("flag"):
        return f"{finding['flag']}={_flag_text(finding['value'])}"
    return finding.get("subject") or finding.get("component") or ""


def _results(result):
    """One result or a list of them (several inputs) as a list."""
    return result if isinstance(result, list) else [result]


def to_sarif(result):
    """The findings as a SARIF 2.1.0 log, for GitHub code scanning and other SARIF viewers.

    result can be a list of results (several inputs): their findings go in one run. For a release
    diff, the results are the findings the new release added.
    """
    if is_diff(result):
        result = {"findings": result["findings"]["added"], "_manifest_path": result.get("_manifest_path")}
    rule_ids = list(RULES)
    rules = []
    for rule_id in rule_ids:
        priority, title, description = RULES[rule_id]
        rules.append({
            "id": rule_id,
            "name": "".join(word.capitalize() for word in rule_id.split('-')),
            "shortDescription": {"text": title},
            "fullDescription": {"text": description},
            "helpUri": PROJECT_URL,
            "defaultConfiguration": {"level": _SARIF_LEVELS[priority]},
            "properties": {
                "tags": ["android", "malware-triage"] if rule_id in MALWARE_TRIAGE_RULES else ["security", "android"],
                "review-priority": priority,
            },
        })

    results = []
    for finding, manifest_path in ((f, r.get("_manifest_path")) for r in _results(result) for f in r["findings"]):
        if "flag" in finding:
            message = f"{finding['flag']}={_flag_text(finding['value'])}: {finding['message']}"
        else:
            message = finding["message"]
        # A resource file that exists on disk is its own location; one inside an APK isn't.
        file = finding.get("file")
        path = file if file and '!/' not in file else (manifest_path or "AndroidManifest.xml")
        location = {"physicalLocation": {
            "artifactLocation": {"uri": _artifact_uri(path)},
            "region": {"startLine": finding.get("line") or 1},
        }}
        if finding.get("component"):
            location["logicalLocations"] = [{"fullyQualifiedName": finding["component"], "kind": "type"}]
        results.append({
            "ruleId": finding["rule_id"],
            "ruleIndex": rule_ids.index(finding["rule_id"]),
            "level": _SARIF_LEVELS[finding["review_priority"]],
            "message": {"text": message},
            "locations": [location],
            "properties": {"review-priority": finding["review_priority"]},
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
    """The findings as a Markdown report; a list of results gives one report after another."""
    if isinstance(result, list):
        return "\n---\n\n".join(to_markdown(r) for r in result)
    if is_diff(result):
        return _diff_markdown(result)
    summary = result["summary"]
    kind = (result.get("input") or {}).get("kind", "xml")
    out = [
        f"# AndroidManifestExplorer report: `{result['package']}`",
        "",
        f"- **Input:** `{result.get('_source') or result.get('_manifest_path', '')}` ({SOURCE_KINDS.get(kind, kind)})",
        f"- **SDK:** {_sdk_plain(result.get('sdk') or {})}",
        f"- **Tool:** AndroidManifestExplorer {__version__}",
        "",
        f"**{summary['components']}** exported component(s) · findings: "
        + " · ".join(f"**{summary[p]}** {p}" for p in PRIORITIES),
    ]
    hidden_note = _hidden_note(summary.get("hidden") or {})
    if hidden_note:
        out += ["", f"_{hidden_note}_"]

    out += ["", "## Findings", ""]
    if result["findings"]:
        out += ["| Review Priority | Rule | Where | Line | Security Context |", "|---|---|---|---|---|"]
        for f in result["findings"]:
            where = f"`{_finding_where(f)}`"
            out.append(f"| {f['review_priority'].upper()} | {f['rule_id']} | {_md(where)} | {f.get('line') or ''} | {_md(f['message'])} |")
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
        out += ["", f"### {entry['review_priority'].upper()} · {COMPONENTS[entry['type']]['label']} `{entry['name']}`", ""]
        out.append(f"- **{_context_label(entry['rule_id'])}:** {entry['message']}")
        out.append(f"- **Exported:** {entry['exported_reason']}")
        if entry.get("enabled") is False:
            out.append("- **Enabled:** false (the app can enable it at runtime)")
        if entry["type"] == 'provider':
            out.append(f"- **Read permission:** {_md_perm(entry.get('readPermission'))}")
            out.append(f"- **Write permission:** {_md_perm(entry.get('writePermission'))}")
            if entry.get("grantUriPermissions") is True:
                out.append("- **grantUriPermissions:** true")
            for pp in entry.get("path_permissions", []):
                out.append(f"- **path-permission** `{pp['path']}`: read {_md_perm(pp['readPermission'])}, "
                           f"write {_md_perm(pp['writePermission'])}")
            commands = [cmds[key] for cmds in entry.get("commands", []) for key, _ in PROVIDER_COMMANDS]
        else:
            out.append(f"- **Permission:** {_md_perm(entry.get('permission'))}")
            commands = entry.get("adb_commands") or [entry["adb_command"]]
            commands = commands + [dl["attack_command"] for dl in entry.get("deep_links", [])]
            for dl in entry.get("deep_links", []):
                if dl.get("uri"):
                    out.append(f"- **Deep link:** `{dl['uri']}`")
                if dl.get("assetlinks_url"):
                    out.append(f"  - App Link: check `{dl['assetlinks_url']}`")
        if entry.get("extras"):
            out.append("- **Extras:** " + ", ".join(f"`{_md(e['name'])}` ({_md(e['type'])})" for e in entry["extras"]))
        for note in entry.get("command_notes", []):
            out.append(f"- **Note:** {_md(note)}")
        if commands:
            out += ["", "```bash", *commands, "```"]
        drozer = entry.get("drozer_commands", []) + [c for cmds in entry.get("commands", []) for c in cmds.get("drozer", [])]
        drozer += [dl["drozer_command"] for dl in entry.get("deep_links", []) if dl.get("drozer_command")]
        if drozer:
            out += ["", "Drozer:", "", "```text", *drozer, "```"]
        if entry.get("poc_kotlin"):
            out += ["", "<details><summary>Kotlin PoC</summary>", "", "```kotlin", entry["poc_kotlin"], "```",
                    "", "</details>"]
    if not result["attack_surface"]:
        out += ["", "No exported components found."]
    return "\n".join(out) + "\n"


def _diff_markdown(diff):
    """A release diff as a Markdown report."""
    def release(side):
        version = _version_text(diff[side].get("app_version"))
        return f"`{diff[side]['package']}`" + (f" {version}" if version else "")
    summary = diff["summary"]
    added = summary["findings_added"]
    out = [
        "# AndroidManifestExplorer release diff",
        "",
        f"- **Old:** {release('old')} (`{diff.get('_old_source') or ''}`)",
        f"- **New:** {release('new')} (`{diff.get('_source') or ''}`)",
        f"- **Tool:** AndroidManifestExplorer {__version__}",
        "",
        f"**{summary['components_added']}** component(s) added · **{summary['components_removed']}** removed · "
        f"**{summary['components_changed']}** changed · new findings: "
        + " · ".join(f"**{added[p]}** {p}" for p in PRIORITIES)
        + f" · **{summary['findings_removed']}** resolved",
        "",
        "## Attack surface changes",
        "",
    ]
    components = diff["components"]
    if any(components.values()):
        out += ["| Change | Review Priority | Component | Detail |", "|---|---|---|---|"]
        for e in components["added"]:
            out.append(f"| added | {e['review_priority'].upper()} | `{_md(e['name'])}` | {_md(e['message'] or '')} |")
        for e in components["changed"]:
            detail = "; ".join(_change_text(f, *v) for f, v in e["changes"].items())
            out.append(f"| changed | {e['review_priority'].upper()} | `{_md(e['name'])}` | {_md(detail)} |")
        for e in components["removed"]:
            out.append(f"| removed | {e['review_priority'].upper()} | `{_md(e['name'])}` | no longer in the attack surface |")
    else:
        out.append("No changes to the exported components.")
    for title, key in (("New findings", "added"), ("Resolved findings", "removed")):
        findings = diff["findings"][key]
        if findings:
            out += ["", f"## {title}", "", "| Review Priority | Rule | Where | Security Context |", "|---|---|---|---|"]
            out += [f"| {f['review_priority'].upper()} | {f['rule_id']} | `{_md(_finding_where(f))}` | {_md(f['message'])} |"
                    for f in findings]
    changes = [f"- Deep link added: `{_md(l['uri'])}` ({_md(l['component'])})" for l in diff["deep_links"]["added"]]
    changes += [f"- Deep link removed: `{_md(l['uri'])}` ({_md(l['component'])})" for l in diff["deep_links"]["removed"]]
    changes += [f"- Permission requested: `{p}`" for p in diff["permissions"]["requested"]["added"]]
    changes += [f"- Permission no longer requested: `{p}`" for p in diff["permissions"]["requested"]["removed"]]
    declared = diff["permissions"]["declared"]
    changes += [f"- Permission declared: `{d['name']}` ({d['protectionLevel']})" for d in declared["added"]]
    changes += [f"- Permission no longer declared: `{d['name']}`" for d in declared["removed"]]
    changes += [f"- `{d['name']}`: " + _change_text("protectionLevel", *d["protectionLevel"]) for d in declared["changed"]]
    changes += ["- " + _change_text(k, *v) for k, v in list(diff["app_flags"].items()) + list(diff["sdk"].items())]
    if changes:
        out += ["", "## Other changes", ""] + changes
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


def _html_theme():
    """Monokai, with a yellow that isn't the REVIEW orange and a magenta that isn't red."""
    from rich.terminal_theme import MONOKAI, TerminalTheme
    colors = [tuple(MONOKAI.ansi_colors[i]) for i in range(16)]
    colors[3] = (230, 219, 116)                 # Monokai's yellow is orange
    colors[5] = colors[13] = (215, 120, 230)    # and its magenta is the same pink-red as its red
    return TerminalTheme(tuple(MONOKAI.background_color), tuple(MONOKAI.foreground_color), colors[:8], colors[8:])


def to_html(result, width=140):
    """The terminal report as a standalone HTML page."""
    recorder = Console(record=True, width=width, file=io.StringIO(), highlight=False,
                       color_system="truecolor", force_terminal=True)
    if is_diff(result):
        render_diff(result, recorder)
        packages = f"{result['old']['package']} → {result['new']['package']}"
    else:
        for i, one in enumerate(_results(result)):
            if i:
                recorder.print()
            render(one, recorder)
        packages = ", ".join(r["package"] for r in _results(result))
    page = recorder.export_html(theme=_html_theme(), code_format=_HTML_PAGE, inline_styles=True)
    return page.replace("@@TITLE@@", html.escape(f"AndroidManifestExplorer: {packages}"))


def format_report(result, fmt):
    """The report as text in one of REPORT_FORMATS. result can be a list of results (several
    inputs): JSON then holds a list, SARIF one run, Markdown and HTML one report after another."""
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
    'normal':     ('priority.review', "any app can request it"),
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


def _priority_theme(console):
    """The review priority styles for console: the exact colours, or ones that stay clear of red on a
    16-colour terminal (Rich would show the orange as bright red there)."""
    colors = PRIORITY_COLORS_16 if console.color_system in ('standard', 'windows') else PRIORITY_COLORS
    styles = {}
    for priority, color in colors.items():
        styles[PRIORITY_STYLE[priority]] = color
        styles[PRIORITY_BADGE[priority]] = f"bold {color}"
    return Theme(styles)


def _priority_badge(priority):
    style = PRIORITY_BADGE[priority]
    return f"[{style}]{priority.upper()}[/{style}]"


def _hidden_note(hidden):
    parts = []
    if hidden.get("sdk"):
        parts.append(f"{hidden['sdk']} component(s) of common SDKs hidden (--include-sdk shows them)")
    others = sum(n for reason, n in hidden.items() if reason != "sdk")
    if others:
        parts.append(f"{others} component(s) hidden by --type, --only-unprotected or --exclude-prefix")
    return "; ".join(parts)


def _panel_findings(result):
    """{component name: findings shown in its panel besides its own exposure finding}."""
    surface = {e["name"]: e["rule_id"] for e in result.get("attack_surface", [])}
    extra = {}
    for f in result.get("findings", []):
        name = f.get("component")
        if name in surface and f["rule_id"] != surface[name]:
            extra.setdefault(name, []).append(f)
    return extra


def _render_app_findings(console, result):
    """Findings that aren't shown in a component panel: flags, network config, secrets, and so on."""
    shown = {e["name"] for e in result.get("attack_surface", [])}
    rows = [f for f in result.get("findings", []) if f.get("component") not in shown]
    if not rows:
        return
    console.print(Rule("[bold cyan]App Findings[/bold cyan]", style="cyan"))
    table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold white",
                  padding=(0, 1), expand=False)
    table.add_column("Review Priority", style="bold", min_width=8)
    table.add_column("Where", style="bold white", min_width=24, overflow="fold")
    table.add_column("Value", min_width=8, overflow="fold")
    table.add_column("Security Context")
    for f in rows:
        color = PRIORITY_STYLE[f["review_priority"]]
        where = f.get("flag") or f.get("subject") or f.get("component") or ""
        value = _flag_text(f["value"]) if "value" in f else ""
        table.add_row(
            _priority_badge(f["review_priority"]),
            escape(where),
            f"[{color}]{escape(value)}[/{color}]",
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


def _append_command(lines, command, label=None, indent="  "):
    lines.append(f"{indent}$ " + _visible(command) + ("  " if label else "\n"), style="dim cyan")
    if label:
        lines.append(f"[{label}]\n", style="dim yellow")


def _append_drozer(lines, command, indent="  "):
    lines.append(f"{indent}dz> " + _visible(command) + "\n", style="dim magenta")


def _append_extras(lines, extras):
    if extras:
        shown = ", ".join(f"{_visible(e['name'])} ({e['type']})" for e in extras)
        lines.append("  Extras      : ", style="dim")
        lines.append(shown + "\n", style="cyan")


def _append_poc(lines, entry):
    if entry.get("poc_kotlin"):
        lines.append("\n  PoC (Kotlin):\n", style="bold green")
        for line in entry["poc_kotlin"].splitlines():
            lines.append("    " + line + "\n", style="green" if not line.startswith("//") else "dim green")


def _component_panel(entry, infos=None, extra=(), show=()):
    """Rich panel for one exported component; extra are other findings about it.

    show can hold 'drozer' and 'poc' to add Drozer commands and the Kotlin PoC snippet.
    """
    infos = infos or {}
    comp_type = entry["type"]
    info = COMPONENTS[comp_type]
    color, label = info['color'], info['label']
    lines = Text()

    priority = entry.get("review_priority")
    if priority:
        lines.append(f"  {_context_label(entry.get('rule_id')):<12}: ", style="dim")
        lines.append(entry.get("message", "") + "\n", style=PRIORITY_STYLE[priority])

    reason = entry.get("exported_reason")
    if reason == 'intent-filter':
        lines.append("  Exported    : ", style="dim")
        lines.append("implicitly (has an intent-filter, no android:exported)\n", style="yellow")
    elif reason == 'sdk-default':
        lines.append("  Exported    : ", style="dim")
        lines.append("by default (targetSdkVersion ≤ 16, no android:exported)\n", style="yellow")
    if entry.get("enabled") is False:
        lines.append("  Enabled     : ", style="dim")
        lines.append("false (disabled in the manifest; the app can enable it at runtime)\n", style="yellow")
    for f in extra:
        lines.append("  Context     : ", style="dim")
        lines.append(f"{f['review_priority'].upper()} ", style=PRIORITY_BADGE[f["review_priority"]])
        lines.append(f["message"] + "\n", style=PRIORITY_STYLE[f["review_priority"]])

    inherited = entry.get("permission_source") == 'application'
    if comp_type == 'provider' and (entry.get("readPermission") or entry.get("writePermission")):
        for label_text, key, verb in (("Read perm   : ", "readPermission", "read"),
                                      ("Write perm  : ", "writePermission", "write")):
            lines.append("  " + label_text, style="dim")
            value = entry.get(key)
            if value:
                _append_permission(lines, value, inherited and value == entry.get("permission"), infos)
            else:
                lines.append("NONE  ", style=PRIORITY_BADGE['review'])
                lines.append(f"(any app can {verb})\n", style=PRIORITY_STYLE['review'])
    else:
        lines.append("  Permission  : ", style="dim")
        permission = entry.get("permission")
        if permission:
            _append_permission(lines, permission, inherited, infos)
        elif entry.get("rule_id") == 'launcher-activity':
            lines.append("NONE  ", style="bold")
            lines.append("(launcher activity)\n", style="dim")
        else:
            lines.append("NONE  ", style=PRIORITY_BADGE['review'])
            lines.append("(No permission required)\n", style=PRIORITY_STYLE['review'])
    _append_extras(lines, entry.get("extras"))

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
            for key, command_label in PROVIDER_COMMANDS:
                if key in cmds:
                    _append_command(lines, cmds[key], command_label)
            if 'drozer' in show:
                for command in cmds.get("drozer", []):
                    _append_drozer(lines, command)
        for note in entry.get("command_notes", []):
            lines.append("  ! " + note + "\n", style="yellow")
    else:
        lines.append("\n")
        if entry.get("targetActivity"):
            lines.append("  Target      : ", style="dim")
            lines.append(entry["targetActivity"] + "\n", style="yellow")
        for command in entry.get("adb_commands") or [entry["adb_command"]]:
            _append_command(lines, command)
        if 'drozer' in show:
            for command in entry.get("drozer_commands", []):
                _append_drozer(lines, command)
        for note in entry.get("command_notes", []):
            lines.append("  ! " + note + "\n", style="yellow")

        deep_links = entry.get("deep_links") or []
        uri_links  = [dl for dl in deep_links if dl.get("uri")]
        mime_links = [dl for dl in deep_links if not dl.get("uri")]
        if uri_links:
            lines.append("\n  Deep Links:\n", style="bold cyan")
            for dl in uri_links:
                lines.append("  [★] ", style="bold green")
                lines.append(dl["uri"] + ("  " if dl.get("assetlinks_url") else "\n"), style="bright_green")
                if dl.get("assetlinks_url"):
                    lines.append("App Link: check " + dl["assetlinks_url"] + "\n", style="cyan")
                _append_default_warning(lines, dl)
                _append_command(lines, dl["attack_command"], indent="      ")
                if 'drozer' in show and dl.get("drozer_command"):
                    _append_drozer(lines, dl["drozer_command"], indent="      ")
        if mime_links:
            lines.append("\n  MIME-Type Intents:\n", style="bold magenta")
            for dl in mime_links:
                lines.append("  [✉] ", style="bold magenta")
                lines.append(f"{dl['action']}  ", style="bright_magenta")
                lines.append(f"({dl['mime_type']})\n", style="white")
                _append_default_warning(lines, dl)
                _append_command(lines, dl["attack_command"], indent="      ")
                if 'drozer' in show and dl.get("drozer_command"):
                    _append_drozer(lines, dl["drozer_command"], indent="      ")

    if 'poc' in show:
        _append_poc(lines, entry)

    title = f"[bold {color}][{label}][/bold {color}]  [white]{escape(entry['name'])}[/white]"
    if priority:
        title = f"{_priority_badge(priority)}  {title}"
    tags = []
    if entry.get("rule_id") == 'system-permission':
        tags.append("system-protected")
    if entry.get("launcher"):
        tags.append("launcher")
    if entry.get("sdk"):
        tags.append("SDK")
    if entry.get("enabled") is False:
        tags.append("disabled")
    if tags:
        title += f"  [dim]{' · '.join(tags)}[/dim]"
    return Panel(lines, title=title, border_style=color, padding=(0, 1), expand=True)


# Printed at the end of the terminal view.
SCOPE_NOTE = ("Note: AndroidManifestExplorer maps the attack surface. Its findings are security-relevant "
              "observations that need further validation, not confirmed vulnerabilities.")


def _version_text(version):
    """'1.2.0 (code 12)', or '' when the manifest has no version."""
    if not version or (version.get("name") is None and version.get("code") is None):
        return ""
    name, code = version.get("name"), version.get("code")
    return f"{name} (code {code})" if name is not None and code is not None else str(name if name is not None else f"code {code}")


def render(result, console, output_path=None, show=()):
    """Print the findings of analyze() to a Rich console."""
    with console.use_theme(_priority_theme(console)):
        _render(result, console, output_path, show)


def _render(result, console, output_path, show):
    source = result.get("input") or {}
    kind = source.get("kind", "xml")
    source_line = ""
    if kind != 'xml':
        parts = ["with resources" if source.get("resources") else "no resources"]
        parts += [name for key, name in (("smali", "smali"), ("dex", "DEX")) if source.get(key)]
        source_line = (f"\n[bold white]Input  :[/bold white] {escape(SOURCE_KINDS.get(kind, kind))} "
                       f"[dim]({', '.join(parts)})[/dim]")
    version = _version_text(result.get("app_version"))
    version_line = f"\n[bold white]Version:[/bold white] {escape(version)}" if version else ""
    console.print(Panel(
        f"[bold white]Package:[/bold white] [cyan]{escape(result['package'])}[/cyan]{version_line}\n"
        f"[bold white]SDK    :[/bold white] {_sdk_summary(result.get('sdk') or {})}{source_line}",
        title="[bold cyan]AndroidManifestExplorer[/bold cyan]",
        subtitle=f"[dim]{escape(result.get('_source') or result.get('_manifest_path', ''))}[/dim]",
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
    for note in result.get("_notes") or []:
        console.print(f"  [yellow]Note:[/yellow] {escape(note)}\n")

    _render_app_findings(console, result)
    _render_permissions(console, result)
    _render_custom_permissions(console, result)

    console.print(Rule("[bold green]Attack Surface[/bold green]", style="green"))
    console.print()
    infos = {p["name"]: p for p in (result.get("permissions") or {}).get("used", [])}
    extra = _panel_findings(result)
    for entry in result["attack_surface"]:
        console.print(_component_panel(entry, infos, extra.get(entry["name"], ()), show))
    if not result["attack_surface"]:
        console.print("  [dim]No exported components found.[/dim]\n")
    summary = result.get("summary") or {}
    hidden_note = _hidden_note(summary.get("hidden") or {})
    if hidden_note:
        console.print(f"  [dim]{escape(hidden_note)}.[/dim]")

    console.print()
    summary_parts = [f"[bold]{len(result['attack_surface'])}[/bold] component(s) found"]
    if summary:
        summary_parts.append("findings: " + " · ".join(f"[{PRIORITY_BADGE[p]}]{summary.get(p, 0)}[/{PRIORITY_BADGE[p]}] {p}"
                                                       for p in PRIORITIES))
    summary_parts.append(f"[bold]{len(result['dangerous_permissions'])}[/bold] dangerous permission(s)")
    if result.get("special_permissions"):
        summary_parts.append(f"[bold]{len(result['special_permissions'])}[/bold] special permission(s)")
    if output_path:
        summary_parts.append(f"output → [cyan]{escape(str(output_path))}[/cyan]")
    console.print(Rule(f"[dim]{' · '.join(summary_parts)}[/dim]", style="dim"))
    console.print(f"[dim]{escape(SCOPE_NOTE)}[/dim]")


def _change_text(field, old, new):
    def show(value):
        return "none" if value is None else _flag_text(value)
    return f"{field} {show(old)} → {show(new)}"


def render_diff(diff, console):
    """Print a diff_results() result to a Rich console."""
    with console.use_theme(_priority_theme(console)):
        _render_diff(diff, console)


def _render_diff(diff, console):
    def release(side):
        info = diff[side]
        version = _version_text(info.get("app_version"))
        return f"[cyan]{escape(info['package'])}[/cyan]" + (f"  {escape(version)}" if version else "")
    old_path, new_path = diff.get("_old_source") or "", diff.get("_source") or ""
    console.print(Panel(
        f"[bold white]Old:[/bold white] {release('old')}  [dim]{escape(old_path)}[/dim]\n"
        f"[bold white]New:[/bold white] {release('new')}  [dim]{escape(new_path)}[/dim]",
        title="[bold cyan]AndroidManifestExplorer · release diff[/bold cyan]",
        border_style="cyan", expand=True, padding=(0, 2)))
    if diff["old"]["package"] != diff["new"]["package"]:
        console.print("  [yellow]Note:[/yellow] the two inputs are different packages.\n")

    def table(*columns):
        t = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold white", padding=(0, 1), expand=False)
        for name in columns:
            t.add_column(name, overflow="fold")
        return t

    components = diff["components"]
    console.print(Rule("[bold green]Attack Surface Changes[/bold green]", style="green"))
    if any(components.values()):
        t = table("Change", "Review Priority", "Type", "Component", "Detail")
        for e in components["added"]:
            t.add_row("[bold cyan]+ added[/bold cyan]", _priority_badge(e["review_priority"]), COMPONENTS[e["type"]]["label"],
                      escape(e["name"]), escape(e["message"] or ""))
        for e in components["changed"]:
            detail = "; ".join(_change_text(f, *v) for f, v in e["changes"].items())
            t.add_row("[bold yellow]~ changed[/bold yellow]", _priority_badge(e["review_priority"]),
                      COMPONENTS[e["type"]]["label"], escape(e["name"]), escape(detail))
        for e in components["removed"]:
            t.add_row("[bold green]- removed[/bold green]", _priority_badge(e["review_priority"]),
                      COMPONENTS[e["type"]]["label"], escape(e["name"]), "no longer in the attack surface")
        console.print(t)
    else:
        console.print("  [dim]No changes to the exported components.[/dim]\n")

    surface_rules = {(e["name"], e["rule_id"]) for e in components["added"] + components["changed"]}
    new_findings = [f for f in diff["findings"]["added"]
                    if (f.get("component"), f["rule_id"]) not in surface_rules]
    if new_findings:
        console.print(Rule("[bold cyan]New Findings[/bold cyan]", style="cyan"))
        t = table("Review Priority", "Rule", "Where", "Security Context")
        for f in new_findings:
            t.add_row(_priority_badge(f["review_priority"]), f["rule_id"], escape(_finding_where(f)), escape(f["message"]))
        console.print(t)
    if diff["findings"]["removed"]:
        console.print(Rule("[bold green]Resolved Findings[/bold green]", style="green"))
        t = table("Review Priority", "Rule", "Where")
        for f in diff["findings"]["removed"]:
            t.add_row(_priority_badge(f["review_priority"]), f["rule_id"], escape(_finding_where(f)))
        console.print(t)

    other = table("Change", "What", "Detail")
    for link in diff["deep_links"]["added"]:
        other.add_row("[bold cyan]+[/bold cyan]", "deep link", escape(f"{link['uri']}  ({link['component']})"))
    for link in diff["deep_links"]["removed"]:
        other.add_row("[bold green]-[/bold green]", "deep link", escape(f"{link['uri']}  ({link['component']})"))
    requested = diff["permissions"]["requested"]
    for name in requested["added"]:
        other.add_row("[bold cyan]+[/bold cyan]", "uses-permission", escape(name))
    for name in requested["removed"]:
        other.add_row("[bold green]-[/bold green]", "uses-permission", escape(name))
    declared = diff["permissions"]["declared"]
    for d in declared["added"]:
        other.add_row("[bold cyan]+[/bold cyan]", "permission", escape(f"{d['name']} ({d['protectionLevel']})"))
    for d in declared["removed"]:
        other.add_row("[bold green]-[/bold green]", "permission", escape(f"{d['name']} ({d['protectionLevel']})"))
    for d in declared["changed"]:
        other.add_row("[bold yellow]~[/bold yellow]", "permission",
                      escape(f"{d['name']}: " + _change_text("protectionLevel", *d["protectionLevel"])))
    for flag, values in diff["app_flags"].items():
        other.add_row("[bold yellow]~[/bold yellow]", "app flag", escape(_change_text(flag, *values)))
    for key, values in diff["sdk"].items():
        other.add_row("[bold yellow]~[/bold yellow]", "SDK", escape(_change_text(key, *values)))
    if other.row_count:
        console.print(Rule("[bold cyan]Other Changes[/bold cyan]", style="cyan"))
        console.print(other)

    summary = diff["summary"]
    added = summary["findings_added"]
    parts = [f"[bold]{summary['components_added']}[/bold] component(s) added",
             f"[bold]{summary['components_removed']}[/bold] removed",
             f"[bold]{summary['components_changed']}[/bold] changed",
             "new findings: " + " · ".join(f"[{PRIORITY_BADGE[p]}]{added[p]}[/{PRIORITY_BADGE[p]}] {p}"
                                           for p in PRIORITIES),
             f"[bold]{summary['findings_removed']}[/bold] resolved"]
    console.print()
    console.print(Rule(f"[dim]{' · '.join(parts)}[/dim]", style="dim"))
    console.print(f"[dim]{escape(SCOPE_NOTE)}[/dim]")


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
    parser.add_argument('paths', nargs='*', metavar='PATH',
                        help='Manifests, apktool folders, APKs or .apks/.xapk bundles to analyze')
    parser.add_argument('-f', '--file', dest='files', action='append', default=[], metavar='FILE',
                        help='AndroidManifest.xml (decoded or binary), APK, .apks or .xapk (repeatable)')
    parser.add_argument('-d', '--dir', dest='dirs', action='append', default=[], metavar='DIR',
                        help='apktool output folder: also reads res/ and apktool.yml (repeatable)')
    parser.add_argument('-V', '--version', action='version', version=f'%(prog)s {__version__}')

    report = parser.add_argument_group('reports')
    report.add_argument('-o', '--output', metavar='FILE',
                        help="Save the report to FILE, or '-' for stdout. The format follows --format, "
                             "else the extension (.json, .sarif, .md, .html), else JSON")
    report.add_argument('--format', choices=REPORT_FORMATS,
                        help='Report format. Without -o the report is written to stdout instead of the terminal view')
    report.add_argument('-q', '--quiet', action='store_true', help="Don't print the terminal view")
    report.add_argument('--no-color', action='store_true', help='Print the terminal view without colors or styles')
    report.add_argument('--fail-on', choices=PRIORITIES + tuple(LEGACY_PRIORITIES), metavar='{review,caution,info}',
                        help=f'Exit with status {EXIT_FINDINGS} if a finding has this review priority or a higher one '
                             '(with --diff: a finding the new release added). critical and warn still work, '
                             'for review and caution')
    report.add_argument('--drozer', action='store_true', help='Show Drozer commands in the terminal view')
    report.add_argument('--poc', action='store_true', help='Show a Kotlin proof-of-concept snippet per component')

    parser.add_argument('--diff', nargs=2, metavar=('OLD', 'NEW'),
                        help='Compare two releases (any kind of input): components, deep links, permissions '
                             'and findings added, removed or changed')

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


def _filters(args):
    return dict(types=[t for group in args.types or [] for t in group], only_unprotected=args.only_unprotected,
                exclude_prefixes=args.exclude_prefix, include_sdk=args.include_sdk)


def _main_diff(args, to_stdout, fmt, term):
    """--diff OLD NEW: compare two releases. Returns the exit code."""
    try:
        old, new = (analyze(path, min_sdk=args.min_sdk, target_sdk=args.target_sdk, **_filters(args))
                    for path in args.diff)
        diff = diff_results(old, new)
    except ManifestError as e:
        error_console.print(f"[bold red][!] Error:[/bold red] {escape(str(e))}")
        return 1
    except Exception as e:  # noqa: BLE001 - report anything else cleanly unless --debug
        if args.debug:
            raise
        error_console.print(f"[bold red][!] Unexpected error:[/bold red] {escape(str(e))}  "
                            "[dim](run with --debug for the traceback)[/dim]")
        return 1
    if not (args.quiet or to_stdout):
        render_diff(diff, term)
    if to_stdout or args.output:
        try:
            write_report(diff, '-' if to_stdout else args.output, fmt)
        except OSError as e:
            error_console.print(f"[bold red][!] Error:[/bold red] Can't write {escape(args.output)}: "
                                f"{escape(e.strerror or str(e))}")
            return 1
    if args.fail_on:
        failing = [f for f in diff["findings"]["added"] if _at_least(f["review_priority"], args.fail_on)]
        if failing:
            error_console.print(f"[bold yellow][!][/bold yellow] {len(failing)} new finding(s) at "
                                f"{args.fail_on.upper()} priority or above: failing (--fail-on {args.fail_on})")
            return EXIT_FINDINGS
    return 0


def main(argv=None):
    """Command-line entry point. Returns the exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    for folder in args.dirs:
        if not Path(folder).is_dir():
            parser.error(f"-d/--dir expects a folder: {folder}")
    inputs = args.files + args.dirs + args.paths
    if args.diff and inputs:
        parser.error("--diff takes the two inputs to compare: don't give others")
    if not inputs and not args.diff:
        parser.error("give a manifest, folder or APK to analyze (-f FILE, -d DIR or PATH)")
    if args.fail_on in LEGACY_PRIORITIES:
        new_name = LEGACY_PRIORITIES[args.fail_on]
        error_console.print(f"[yellow]Note:[/yellow] --fail-on {args.fail_on} is deprecated: use --fail-on {new_name} "
                            "(same threshold)")
        args.fail_on = new_name
    to_stdout = args.output == '-' or (args.output is None and args.format is not None)
    fmt = args.format or format_for_path(args.output)
    term = Console(file=console.file, highlight=False, color_system=None) if args.no_color else console
    if args.diff:
        return _main_diff(args, to_stdout, fmt, term)
    show = {name for name, on in (('drozer', args.drozer), ('poc', args.poc)) if on}

    results, failed = [], 0
    for path in inputs:
        try:
            result = analyze(path, min_sdk=args.min_sdk, target_sdk=args.target_sdk, **_filters(args))
        except ManifestError as e:
            error_console.print(f"[bold red][!] Error:[/bold red] {escape(str(e))}")
            failed += 1
            continue
        except Exception as e:  # noqa: BLE001 - report anything else cleanly unless --debug
            if args.debug:
                raise
            error_console.print(f"[bold red][!] Unexpected error:[/bold red] {escape(str(path))}: {escape(str(e))}  "
                                "[dim](run with --debug for the traceback)[/dim]")
            failed += 1
            continue
        if not (args.quiet or to_stdout):
            if results:
                term.print()
            render(result, term, args.output, show)
        results.append(result)

    if results and (to_stdout or args.output):
        try:
            write_report(results if len(inputs) > 1 else results[0], '-' if to_stdout else args.output, fmt)
        except OSError as e:
            error_console.print(f"[bold red][!] Error:[/bold red] Can't write {escape(args.output)}: "
                                f"{escape(e.strerror or str(e))}")
            return 1
    if failed:
        return 1

    if args.fail_on:
        failing = [f for result in results for f in result["findings"]
                   if _at_least(f["review_priority"], args.fail_on)]
        if failing:
            error_console.print(f"[bold yellow][!][/bold yellow] {len(failing)} finding(s) at "
                                f"{args.fail_on.upper()} priority or above: failing (--fail-on {args.fail_on})")
            return EXIT_FINDINGS
    return 0


if __name__ == "__main__":
    sys.exit(main())
