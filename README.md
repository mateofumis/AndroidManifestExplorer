# **📲 AndroidManifestExplorer**

<img width="1800" height="450" alt="logo_banner" src="https://raw.githubusercontent.com/mateofumis/AndroidManifestExplorer/refs/heads/main/assets/logo_banner.png" />

---

![GitHub Release](https://img.shields.io/github/v/release/mateofumis/AndroidManifestExplorer)
![PyPI - Version](https://img.shields.io/pypi/v/AndroidManifestExplorer)
![PyPI - Downloads](https://img.shields.io/pypi/dm/AndroidManifestExplorer)

A high-performance static analysis utility designed to automate the discovery of attack surfaces in Android applications. By parsing decompiled `AndroidManifest.xml` files, this tool identifies exposed components, security misconfigurations, deep-link vectors, and dangerous permission usage, providing ready-to-use `adb` payloads for immediate dynamic verification.

## **🎯 Security Objectives**

* **Attack Surface Mapping**: Identify all exported Activities, Services, Broadcast Receivers, and Content Providers.  
* **Implicit Export Detection**: Flag components that are exported by default due to the presence of intent-filters without explicit `android:exported="false"` attributes, and content providers that are exported by default because the app targets SDK 16 or lower. SDK levels are read from `<uses-sdk>` or, for apktool output, from the `apktool.yml` next to the manifest.
* **Deep Link Analysis**: Extract URI schemes, hosts, and paths to facilitate intent-fuzzing and unauthorized navigation testing.
* **MIME-Type Intent Detection**: Identify activities handling file-sharing and content intents (`ACTION_SEND`, `ACTION_VIEW` with MIME types) and generate targeted ADB commands.
* **Dangerous Permissions Audit**: Match declared `<uses-permission>` and `<uses-permission-sdk-23>` entries against 40+ Android runtime (dangerous) permissions, plus special-access permissions such as `SYSTEM_ALERT_WINDOW` and `MANAGE_EXTERNAL_STORAGE`, with risk descriptions and any `maxSdkVersion` limit.
* **Provider Vulnerability Analysis**: Generate SQLi test payloads, LFI traversal commands, and detect `grantUriPermissions` and `path-permission` misconfigurations.
* **Config Analysis**: Detect high-risk application flags such as `debuggable="true"`, `allowBackup="true"`, `usesCleartextTraffic="true"`, `sharedUserId`, `networkSecurityConfig`, and `testOnly="true"`.
* **JSON Output**: Export all findings as structured JSON for pipeline integration and further processing.

## **🚀 Installation**

### Prerequisites
- Python 3.9+
- [apktool](https://apktool.org/) (for decompiling binary XML)

### **Setup**

1. Clone the repository and install the dependencies:

```bash
$: git clone https://github.com/mateofumis/AndroidManifestExplorer.git
$: cd AndroidManifestExplorer
$: pip install .
```

- Alternatively, install the requirements directly:

```bash
$: pip install -r requirements.txt
```

1. Using PyPI (Available for `pip` or `pipx`)

```bash
# with pip/pip3
$: pip install AndroidManifestExplorer
# or pipx
$: pipx install AndroidManifestExplorer
```

## **🛠 Usage Workflow**

### **1. Decompile Target APK**

The tool operates on the plain-text XML output of `apktool`.

```bash
$: apktool d target_app.apk -o output_dir
```

### **2. Execute Scan**

Run the explorer against the generated manifest:

```bash
$: AndroidManifestExplorer -f output_dir/AndroidManifest.xml
```

Optionally save all findings to a JSON file:

```bash
$: AndroidManifestExplorer -f output_dir/AndroidManifest.xml -o output.json
```

If running the script directly without installation:

```bash
$: python3 AndroidManifestExplorer.py -f output_dir/AndroidManifest.xml
$: python3 AndroidManifestExplorer.py -f output_dir/AndroidManifest.xml -o output.json
```

Other options:

| Option | Description |
|--------|-------------|
| `--min-sdk N`, `--target-sdk N` | Override the SDK levels found in `<uses-sdk>` or `apktool.yml` (apktool removes `<uses-sdk>` from the decoded manifest, so pass these if you scan a manifest copied out of its apktool folder) |
| `-V`, `--version` | Print the version and exit |
| `--debug` | Show the full traceback if something unexpected fails |

The command exits with status `0` after a scan and `1` if the manifest can't be read.

### **Use it from Python**

```python
import AndroidManifestExplorer as ame

result = ame.analyze("output_dir/AndroidManifest.xml")   # findings as a dict, nothing printed
print(len(result["attack_surface"]), "exported components")
```

## **📊 Technical Output Overview**

The tool produces color-coded Rich terminal output organized into the following sections:

### **App Flags**

A severity-sorted table reporting dangerous application-level attributes:

| Severity | Flag |
|----------|------|
| CRITICAL | `debuggable="true"` — enables ADB debugging, data extraction, and RCE |
| CRITICAL | `allowBackup="true"` — allows full data extraction via `adb backup` |
| WARN | `usesCleartextTraffic="true"` — permits unencrypted HTTP traffic (MITM risk) |
| WARN | `sharedUserId` — app shares a Linux UID with other packages (privilege escalation risk) |
| INFO | `networkSecurityConfig` — custom network security policy defined, review recommended |
| INFO | `testOnly="true"` — test or debug APK |

### **Dangerous Permissions**

Matches all `<uses-permission>` and `<uses-permission-sdk-23>` declarations against 40+ Android runtime (dangerous) permissions (covering location, camera, microphone, contacts, SMS, storage, phone state, notifications, Bluetooth, nearby Wi-Fi devices, and more) and displays each match with a risk description. Permissions limited with `android:maxSdkVersion` are marked, e.g. `(only up to SDK 28)`.

A second table lists **special and sensitive permissions** that aren't runtime permissions but are granted through special app access or restricted by Google Play policy: `MANAGE_EXTERNAL_STORAGE`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, `WRITE_SETTINGS`, `PACKAGE_USAGE_STATS`, `QUERY_ALL_PACKAGES` and `SCHEDULE_EXACT_ALARM`.

### **Attack Surface**

One panel per exported or implicitly-exported component, color-coded by type. The permission shown is the one Android enforces: the component's own `android:permission`, or the `<application android:permission>` it inherits (marked `(from <application>)`).

* 🟢 **Activities** (`am start -n`) — shows protecting permission, intent-filter actions/categories/MIME types, deep links with ready-to-run ADB commands, and MIME-type-only intents (e.g. `ACTION_SEND image/*`).
* 🔵 **Services** (`am startservice -n`) — shows protecting permission and trigger command.
* 🟣 **Receivers** (`am broadcast -n`) — shows protecting permission and trigger command.
* 🔴 **Providers** (`content query --uri`) — shows the read and write permissions separately (`android:readPermission` / `android:writePermission`, each falling back to `android:permission` and then to the application's), so a provider protected for reading but writable by any app stands out. Generates three payloads per authority:
  - Plain query: `adb shell content query --uri content://<authority>/`
  - SQLi test: same command with `--where "1=1"`
  - LFI test: `adb shell content read --uri content://<authority>/../../../../../../data/data/<package>/databases/`
  - Warns if `grantUriPermissions="true"` is set or `<path-permission>` elements are present.

### **JSON Output Schema**

When `-o` is provided, findings are saved as structured JSON:

```json
{
  "package": "com.manifestexploitable.app",
  "app_flags": {
    "sharedUserId": "com.manifestexploitable.shared",
    "debuggable": "true",
    "allowBackup": "true",
    "testOnly": "true",
    "usesCleartextTraffic": "true",
    "networkSecurityConfig": "@xml/network_security_config"
  },
  "dangerous_permissions": [
    "android.permission.CAMERA",
    "android.permission.READ_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_EXTERNAL_STORAGE"
  ],
  "attack_surface": [
    {
      "type": "activity",
      "name": "com.manifestexploitable.app.MainActivity",
      "permission": null,
      "intent_filters": [
        {
          "actions": [
            "android.intent.action.MAIN"
          ],
          "categories": [
            "android.intent.category.LAUNCHER"
          ]
        }
      ],
      "adb_command": "adb shell am start -n com.manifestexploitable.app/com.manifestexploitable.app.MainActivity"
    },
    {
      "type": "activity",
      "name": "com.manifestexploitable.app.TransferActivity",
      "permission": null,
      "intent_filters": [],
      "adb_command": "adb shell am start -n com.manifestexploitable.app/com.manifestexploitable.app.TransferActivity"
    },
    {
      "type": "activity",
      "name": "com.manifestexploitable.app.DeepLinkActivity",
      "permission": null,
      "intent_filters": [
        {
          "actions": [
            "android.intent.action.VIEW"
          ],
          "categories": [
            "android.intent.category.DEFAULT",
            "android.intent.category.BROWSABLE"
          ]
        },
        {
          "actions": [
            "android.intent.action.VIEW"
          ],
          "categories": [
            "android.intent.category.DEFAULT",
            "android.intent.category.BROWSABLE"
          ]
        }
      ],
      "adb_command": "adb shell am start -n com.manifestexploitable.app/com.manifestexploitable.app.DeepLinkActivity",
      "deep_links": [
        {
          "uri": "manifestexploitable://open/transfer",
          "action": "android.intent.action.VIEW",
          "attack_command": "adb shell am start -W -a android.intent.action.VIEW -d 'manifestexploitable://open/transfer' com.manifestexploitable.app"
        },
        {
          "uri": "https://manifestexploitable.com/account/.*",
          "action": "android.intent.action.VIEW",
          "attack_command": "adb shell am start -W -a android.intent.action.VIEW -d 'https://manifestexploitable.com/account/' com.manifestexploitable.app"
        }
      ]
    },
    {
      "type": "activity",
      "name": "com.manifestexploitable.app.AdminPanelActivity",
      "permission": "com.manifestexploitable.app.ACCESS_ACCOUNTS",
      "intent_filters": [],
      "adb_command": "adb shell am start -n com.manifestexploitable.app/com.manifestexploitable.app.AdminPanelActivity"
    },
    {
      "type": "receiver",
      "name": "com.manifestexploitable.app.SmsInterceptReceiver",
      "permission": null,
      "intent_filters": [
        {
          "actions": [
            "android.provider.Telephony.SMS_RECEIVED"
          ]
        }
      ],
      "adb_command": "adb shell am broadcast -n com.manifestexploitable.app/com.manifestexploitable.app.SmsInterceptReceiver"
    },
    {
      "type": "receiver",
      "name": "com.manifestexploitable.app.AdminCommandReceiver",
      "permission": null,
      "intent_filters": [],
      "adb_command": "adb shell am broadcast -n com.manifestexploitable.app/com.manifestexploitable.app.AdminCommandReceiver"
    },
    {
      "type": "service",
      "name": "com.manifestexploitable.app.DataSyncService",
      "permission": null,
      "intent_filters": [
        {
          "actions": [
            "com.manifestexploitable.app.action.SYNC"
          ]
        }
      ],
      "adb_command": "adb shell am startservice -n com.manifestexploitable.app/com.manifestexploitable.app.DataSyncService"
    },
    {
      "type": "service",
      "name": "com.manifestexploitable.app.RemoteControlService",
      "permission": "com.manifestexploitable.app.VIEW_TRANSACTIONS",
      "intent_filters": [],
      "adb_command": "adb shell am startservice -n com.manifestexploitable.app/com.manifestexploitable.app.RemoteControlService"
    },
    {
      "type": "provider",
      "name": "com.manifestexploitable.app.AccountsProvider",
      "permission": null,
      "grantUriPermissions": "true",
      "adb_command": "adb shell content query --uri content://com.manifestexploitable.app.accounts/",
      "sqli_test": "adb shell content query --uri content://com.manifestexploitable.app.accounts/ --where \"1=1\"",
      "lfi_test": "adb shell content read --uri content://com.manifestexploitable.app.accounts/../../../../../../data/data/com.manifestexploitable.app/databases/",
      "path_permissions": [
        {
          "path": "/transactions",
          "readPermission": "com.manifestexploitable.app.VIEW_TRANSACTIONS",
          "writePermission": null
        },
        {
          "path": "/admin",
          "readPermission": "com.manifestexploitable.app.ACCESS_ACCOUNTS",
          "writePermission": "com.manifestexploitable.app.ACCESS_ACCOUNTS"
        }
      ]
    },
    {
      "type": "provider",
      "name": "com.manifestexploitable.app.UserDataProvider",
      "permission": null,
      "grantUriPermissions": null,
      "adb_command": "adb shell content query --uri content://com.manifestexploitable.app.userdata/",
      "sqli_test": "adb shell content query --uri content://com.manifestexploitable.app.userdata/ --where \"1=1\"",
      "lfi_test": "adb shell content read --uri content://com.manifestexploitable.app.userdata/../../../../../../data/data/com.manifestexploitable.app/databases/"
    }
  ]
}
```

### **Preview**

![Preview Image](https://raw.githubusercontent.com/mateofumis/AndroidManifestExplorer/refs/heads/main/assets/preview.png)

## **🧪 Development**

```bash
$: pip install -e ".[test]"
$: pytest
```

`sample/AndroidManifest.xml` is the reference manifest: the tests check that its output matches `sample/output.json`. When a change alters the output on purpose, regenerate it with `AndroidManifestExplorer -f sample/AndroidManifest.xml -o sample/output.json` and review the diff.

Releases are published to PyPI by GitHub Actions when a `v*` tag matching the version in `AndroidManifestExplorer.py` is pushed.

## **⚖️  Disclaimer**

This tool is intended for professional security research and authorized penetration testing only. Unauthorized use against systems without prior written consent is strictly prohibited and may violate local and international laws. The developer assumes no liability for misuse or damage caused by this utility.
