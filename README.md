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
* **Deep Link Analysis**: Extract URI schemes, hosts, ports, paths (`path`, `pathPrefix`, `pathPattern`, `pathSuffix`, `pathAdvancedPattern`) and scheme-specific parts (`ssp*`), and turn wildcards and patterns into concrete test URIs (e.g. `https://*.example.com/files/.*\\.json` → `https://test.example.com/files/test.json`) to facilitate intent-fuzzing and unauthorized navigation testing. Filters without the `DEFAULT` category, which implicit intents can't reach, are flagged and get a command that names the component.
* **MIME-Type Intent Detection**: Identify activities handling file-sharing and content intents (`ACTION_SEND`, `ACTION_VIEW` with MIME types) and generate targeted ADB commands.
* **Dangerous Permissions Audit**: Match declared `<uses-permission>` and `<uses-permission-sdk-23>` entries against 40+ Android runtime (dangerous) permissions, plus special-access permissions such as `SYSTEM_ALERT_WINDOW` and `MANAGE_EXTERNAL_STORAGE`, with their official Android descriptions and any `maxSdkVersion` limit.
* **Provider Vulnerability Analysis**: Generate SQLi test payloads, LFI traversal commands, and detect `grantUriPermissions` and `path-permission` misconfigurations.
* **Config Analysis**: Detect high-risk application flags such as `debuggable="true"`, `allowBackup="true"`, `usesCleartextTraffic="true"`, `sharedUserId`, `networkSecurityConfig`, and `testOnly="true"`.
* **Custom Permission Checks**: Read `<permission>` declarations and resolve the protection level of every permission guarding a component, so a component behind a `normal` permission (which any app can request) is flagged, and a custom permission the app uses but never declares is reported as a permission-squatting risk. System permissions such as `BIND_JOB_SERVICE` are recognized from the levels in the Android reference.
* **Severity Ranking**: Every finding is `CRITICAL`, `WARN` or `INFO`, and components are sorted by it. The launcher activity and system-protected components are informational, and components of common SDKs (AndroidX, Firebase, Play services, Facebook...) are hidden unless asked for.
* **CI Reports**: JSON, SARIF (for GitHub code scanning), Markdown and HTML reports, and `--fail-on` to fail a pipeline step on findings of a given severity.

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
| `-o FILE` | Save the report to `FILE`. The format follows `--format`, else the extension (`.json`, `.sarif`, `.md`, `.html`), else JSON. `-o -` writes it to stdout instead of the terminal view |
| `--format json\|sarif\|md\|html` | Report format. Without `-o`, the report is written to stdout instead of the terminal view |
| `--fail-on critical\|warn\|info` | Exit with status `3` if a finding has this severity or a higher one |
| `-q`, `--quiet` | Don't print the terminal view |
| `--no-color` | Print the terminal view without colors or styles |
| `--type TYPE[,TYPE]` | Only show these component types: `activity` (includes `activity-alias`), `activity-alias`, `service`, `receiver`, `provider` |
| `--only-unprotected` | Only show components any app can reach: no permission, or a `normal`-level one |
| `--exclude-prefix PREFIX` | Hide components whose class name starts with `PREFIX` (repeatable) |
| `--include-sdk` | Show components of common SDKs (AndroidX, Firebase, Play services...), hidden by default |
| `--min-sdk N`, `--target-sdk N` | Override the SDK levels found in `<uses-sdk>` or `apktool.yml` (apktool removes `<uses-sdk>` from the decoded manifest, so pass these if you scan a manifest copied out of its apktool folder) |
| `-V`, `--version` | Print the version and exit |
| `--debug` | Show the full traceback if something unexpected fails |

Exit status: `0` after a scan, `1` if the manifest can't be read or the report can't be written, `2` for invalid options, and `3` when `--fail-on` finds something. Errors are printed to stderr.

The filters apply to every output, and to `--fail-on`: a component that is filtered out doesn't fail the build.

### **Use it in CI**

Scan a manifest and show the findings in GitHub code scanning:

```yaml
jobs:
  manifest:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - name: Scan AndroidManifest.xml
        run: |
          pipx install AndroidManifestExplorer
          AndroidManifestExplorer -f app/src/main/AndroidManifest.xml -o manifest.sarif -q --fail-on critical
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: manifest.sarif
```

A source manifest doesn't include what libraries merge into it: to check the final one, scan the merged manifest that the build writes under `app/build/intermediates/`, or the apktool output of the release APK.

### **Use it from Python**

```python
import AndroidManifestExplorer as ame

result = ame.analyze("output_dir/AndroidManifest.xml")   # findings as a dict, nothing printed
print(result["summary"])                                  # components shown, findings per severity
print(ame.format_report(result, "sarif"))                 # or "json", "md", "html"
```

`analyze()` takes the filters as keyword arguments: `types`, `only_unprotected`, `exclude_prefixes` and `include_sdk`.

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

Matches all `<uses-permission>` and `<uses-permission-sdk-23>` declarations against 40+ Android runtime (dangerous) permissions (covering location, camera, microphone, contacts, SMS, storage, phone state, notifications, Bluetooth, nearby Wi-Fi and local network devices, ranging, and more) and displays each match with its description. Descriptions are quoted from the [Android `Manifest.permission` reference](https://developer.android.com/reference/android/Manifest.permission) (the first sentence of each entry). Permissions limited with `android:maxSdkVersion` are marked, e.g. `(only up to SDK 28)`.

A second table lists **special and sensitive permissions** that aren't runtime permissions but are granted through special app access or restricted by Google Play policy: `MANAGE_EXTERNAL_STORAGE`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, `WRITE_SETTINGS`, `PACKAGE_USAGE_STATS`, `QUERY_ALL_PACKAGES` and `SCHEDULE_EXACT_ALARM`.

### **Custom Permissions**

Lists the permissions the app declares with `<permission>`, with their `android:protectionLevel` (`normal` when none is given) and how many exported components each protects, followed by the custom permissions that guard a component but aren't declared by the app:

| Protection level | Who can hold it |
|------------------|-----------------|
| `normal` | Any app that requests it: no protection at all |
| `dangerous` | Any app the user grants it to at runtime |
| `signature` and levels built on it (`signature\|privileged`, `signatureOrSystem`...) | Only apps signed with the same key (and, for the extra flags, some system apps) |
| not declared | Any app that declares it first: an attacker app installed before the app, or on a device without the app that normally defines it, can declare it and grant it to itself (permission squatting) |

### **Attack Surface**

One panel per exported or implicitly-exported component, color-coded by type and sorted by severity. The permission shown is the one Android enforces: the component's own `android:permission`, or the `<application android:permission>` it inherits (marked `(from <application>)`), with where it is defined and who can hold it.

Each component gets a severity from the weakest permission that guards it (for providers, the weaker of the read and write sides):

| Severity | When |
|----------|------|
| CRITICAL | No permission, or a `normal`-level one |
| WARN | A `dangerous` or special-access permission, a custom permission the app doesn't declare, or one whose level is unknown |
| INFO | A `signature` permission, a system permission such as `BIND_JOB_SERVICE` (labelled `system-protected`), or the launcher activity when it has no other intent filters |

Components of common SDKs and support libraries are hidden by default, with a count at the end of the section; `--include-sdk` shows them, labelled `SDK`. The app's own package is never treated as an SDK.

* 🟢 **Activities** (`am start -n`) — shows protecting permission, intent-filter actions/categories/MIME types, deep links with ready-to-run ADB commands, and MIME-type-only intents (e.g. `ACTION_SEND image/*`). Deep-link commands are quoted for both the host and the device shell, so URIs containing `?`, `&` or `'` arrive intact: `adb shell "am start -W -a android.intent.action.VIEW -d '<uri>' <package>"`.
* 🔵 **Services** (`am startservice -n`) — shows protecting permission and trigger command.
* 🟣 **Receivers** (`am broadcast -n`) — shows protecting permission and trigger command.
* 🔴 **Providers** (`content query --uri`) — shows the read and write permissions separately (`android:readPermission` / `android:writePermission`, each falling back to `android:permission` and then to the application's), so a provider protected for reading but writable by any app stands out. Generates three payloads per authority:
  - Plain query: `adb shell content query --uri content://<authority>/`
  - SQLi test: same command with `--where "1=1"`
  - LFI test: `adb shell content read --uri content://<authority>/../../../../../../data/data/<package>/databases/`
  - Warns if `grantUriPermissions="true"` is set or `<path-permission>` elements are present.

### **JSON Output Schema**

`-o report.json` (or `-o -`) saves the findings as JSON. This is the output for [`sample/AndroidManifest.xml`](sample/AndroidManifest.xml), shortened to two findings and two components; [`sample/output.json`](sample/output.json) has all of it:

```json
{
  "schema_version": 2,
  "tool": {
    "name": "AndroidManifestExplorer",
    "version": "2.3.0"
  },
  "package": "com.manifestexploitable.app",
  "sdk": {
    "minSdkVersion": 21,
    "targetSdkVersion": 30,
    "source": "uses-sdk"
  },
  "app_flags": {
    "sharedUserId": "com.manifestexploitable.shared",
    "debuggable": true,
    "allowBackup": true,
    "testOnly": true,
    "usesCleartextTraffic": true,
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
  "special_permissions": [],
  "permission_max_sdk": {},
  "permissions": {
    "declared": [
      {
        "name": "com.manifestexploitable.app.ACCESS_ACCOUNTS",
        "protectionLevel": "normal",
        "protection": "normal",
        "line": 20
      }
    ],
    "used": [
      {
        "name": "com.manifestexploitable.app.ACCESS_ACCOUNTS",
        "origin": "app",
        "protectionLevel": "normal",
        "protection": "normal",
        "components": [
          "com.manifestexploitable.app.AdminPanelActivity",
          "com.manifestexploitable.app.AccountsProvider",
          "com.manifestexploitable.app.UserDataProvider"
        ]
      },
      {
        "name": "com.manifestexploitable.app.VIEW_TRANSACTIONS",
        "origin": "undeclared",
        "protectionLevel": null,
        "protection": "undeclared",
        "components": [
          "com.manifestexploitable.app.AccountsProvider",
          "com.manifestexploitable.app.RemoteControlService"
        ]
      },
      {
        "name": "android.permission.BIND_JOB_SERVICE",
        "origin": "system",
        "protectionLevel": "signature",
        "protection": "signature",
        "components": [
          "com.manifestexploitable.app.SyncJobService"
        ]
      }
    ]
  },
  "summary": {
    "components": 11,
    "critical": 10,
    "warn": 3,
    "info": 4,
    "hidden": {
      "sdk": 1
    }
  },
  "findings": [
    {
      "rule_id": "debuggable",
      "severity": "critical",
      "message": "Potential data extraction and RCE.",
      "flag": "debuggable",
      "value": true,
      "line": 25
    },
    {
      "rule_id": "normal-permission",
      "severity": "critical",
      "message": "Protected by com.manifestexploitable.app.ACCESS_ACCOUNTS, a normal-level permission: any app that requests it can start it.",
      "component": "com.manifestexploitable.app.AdminPanelActivity",
      "type": "activity",
      "line": 73
    }
  ],
  "attack_surface": [
    {
      "type": "activity",
      "name": "com.manifestexploitable.app.AdminPanelActivity",
      "exported_reason": "explicit",
      "severity": "critical",
      "protection": "normal",
      "rule_id": "normal-permission",
      "message": "Protected by com.manifestexploitable.app.ACCESS_ACCOUNTS, a normal-level permission: any app that requests it can start it.",
      "sdk": false,
      "launcher": false,
      "line": 73,
      "permission": "com.manifestexploitable.app.ACCESS_ACCOUNTS",
      "permission_source": "component",
      "intent_filters": [],
      "adb_command": "adb shell am start -n com.manifestexploitable.app/com.manifestexploitable.app.AdminPanelActivity"
    },
    {
      "type": "provider",
      "name": "com.manifestexploitable.app.UserDataProvider",
      "exported_reason": "explicit",
      "severity": "critical",
      "protection": "none",
      "rule_id": "exported-without-permission",
      "message": "Exported provider with no write permission: any app can write it.",
      "sdk": false,
      "line": 153,
      "permission": null,
      "permission_source": null,
      "readPermission": "com.manifestexploitable.app.ACCESS_ACCOUNTS",
      "writePermission": null,
      "grantUriPermissions": null,
      "authorities": [
        "com.manifestexploitable.app.userdata"
      ],
      "adb_command": "adb shell content query --uri content://com.manifestexploitable.app.userdata/",
      "sqli_test": "adb shell content query --uri content://com.manifestexploitable.app.userdata/ --where \"1=1\"",
      "lfi_test": "adb shell content read --uri content://com.manifestexploitable.app.userdata/../../../../../../data/data/com.manifestexploitable.app/databases/",
      "commands": [
        {
          "authority": "com.manifestexploitable.app.userdata",
          "adb_command": "adb shell content query --uri content://com.manifestexploitable.app.userdata/",
          "sqli_test": "adb shell content query --uri content://com.manifestexploitable.app.userdata/ --where \"1=1\"",
          "lfi_test": "adb shell content read --uri content://com.manifestexploitable.app.userdata/../../../../../../data/data/com.manifestexploitable.app/databases/"
        }
      ]
    }
  ]
}
```

Fields worth knowing:

| Key | Meaning |
|-----|---------|
| `schema_version` | Version of this structure: `2` since AndroidManifestExplorer 2.3.0. It changes when a key is renamed, removed or changes type |
| `summary` | Number of components shown, findings per severity, and components hidden by each filter (`sdk`, `prefix`, `type`, `protected`) |
| `findings` | One entry per finding, most severe first: `rule_id`, `severity` (`critical`, `warn`, `info`), `message`, the `component` or app `flag` it concerns, and the manifest `line` |
| `permissions.declared` | The app's `<permission>` elements, with `protectionLevel` as written and `protection`, the level it maps to |
| `permissions.used` | Every permission guarding a component shown: `origin` (`app`, `system` or `undeclared`), level and the components it protects |
| `sdk` | `minSdkVersion`, `targetSdkVersion` and where they were read from (`uses-sdk`, `apktool.yml`, `command line`) |
| `special_permissions`, `permission_max_sdk` | Special-access permissions requested, and any `android:maxSdkVersion` limits |
| `exported_reason` | Why a component is reachable: `explicit`, `intent-filter` or `sdk-default` |
| `severity`, `protection`, `rule_id`, `message` | The component's risk. `protection` is the weakest permission guarding it: `none`, `normal`, `undeclared`, `dangerous`, `appop` (special access), `unknown` or `signature` |
| `sdk`, `launcher`, `line` | Whether the component belongs to a common SDK, whether it is a launcher activity, and its line in the manifest |
| `permission`, `permission_source` | The enforced permission and whether it is the component's own or inherited from `<application>` |
| `readPermission`, `writePermission` | Providers only: `null` on one side means any app can read or write |
| `authorities`, `commands` | Providers only: every authority, with its query, SQLi and LFI commands (`adb_command`, `sqli_test` and `lfi_test` at the top level repeat the first authority's) |
| `deep_links[].test_uri` | A concrete URI matching the declared pattern; `uri` is the pattern as declared |
| `deep_links[].has_default_category` | `false` means implicit intents can't reach the filter, so the command names the component |

Changes in schema 2 (2.3.0) from the earlier output: `app_flags` and `grantUriPermissions` hold booleans instead of `"true"`/`"false"` strings, components are sorted by severity, SDK components are left out unless `--include-sdk` is given, and `schema_version`, `tool`, `permissions`, `summary`, `findings` and the per-component risk fields are new.

The other formats carry the same findings: `.sarif` for code scanning (each finding points at its line in the manifest), `.md` for a report to read or attach to a pull request, and `.html` for the terminal view as a standalone page.

### **Preview**

![Preview Image](https://raw.githubusercontent.com/mateofumis/AndroidManifestExplorer/refs/heads/main/assets/preview.png)

## **🧪 Development**

```bash
$: pip install -e ".[test]"
$: pytest
```

`sample/AndroidManifest.xml` is the reference manifest: the tests check that its output matches `sample/output.json`. When a change alters the output on purpose, regenerate it with `AndroidManifestExplorer -f sample/AndroidManifest.xml -q -o sample/output.json` and review the diff.

Releases are published to PyPI by GitHub Actions when a `v*` tag matching the version in `AndroidManifestExplorer.py` is pushed.

## **⚖️  Disclaimer**

This tool is intended for professional security research and authorized penetration testing only. Unauthorized use against systems without prior written consent is strictly prohibited and may violate local and international laws. The developer assumes no liability for misuse or damage caused by this utility.
