# **📲 AndroidManifestExplorer**

<img width="1800" height="450" alt="logo_banner" src="https://raw.githubusercontent.com/mateofumis/AndroidManifestExplorer/refs/heads/main/assets/logo_banner.png" />

---

![GitHub Release](https://img.shields.io/github/v/release/mateofumis/AndroidManifestExplorer)
![PyPI - Version](https://img.shields.io/pypi/v/AndroidManifestExplorer)
![PyPI - Downloads](https://img.shields.io/pypi/dm/AndroidManifestExplorer)

A high-performance static analysis utility designed to automate the discovery of attack surfaces in Android applications. By reading the `AndroidManifest.xml` of an APK (straight from the APK, or decoded with apktool), this tool identifies exposed components, security misconfigurations, deep-link vectors, and dangerous permission usage, providing ready-to-use `adb` payloads for immediate dynamic verification.

> **Note:** AndroidManifestExplorer is built for attack surface discovery. Its findings are security-relevant observations that need further validation, such as testing on a device or reviewing the code, not confirmed vulnerabilities.

## **🎯 Security Objectives**

* **APK Input**: Read an APK, a split-APK bundle (`.apks`, `.xapk`) or a binary `AndroidManifest.xml` directly, without decompiling: the binary manifest and `resources.arsc` are decoded with the standard library, including manifests tampered with to break analysis tools. apktool output folders work too, and several inputs can be scanned in one run.
* **Attack Surface Mapping**: Identify all exported Activities, Services, Broadcast Receivers, and Content Providers, including disabled ones, which the app can enable at runtime.  
* **Implicit Export Detection**: Flag components that are exported by default due to the presence of intent-filters without explicit `android:exported="false"` attributes, and content providers that are exported by default because the app targets SDK 16 or lower. SDK levels are read from `<uses-sdk>` or, for apktool output, from the `apktool.yml` next to the manifest.
* **Deep Link Analysis**: Extract URI schemes, hosts, ports, paths (`path`, `pathPrefix`, `pathPattern`, `pathSuffix`, `pathAdvancedPattern`) and scheme-specific parts (`ssp*`), and turn wildcards and patterns into concrete test URIs (e.g. `https://*.example.com/files/.*\\.json` → `https://test.example.com/files/test.json`) to facilitate intent-fuzzing and unauthorized navigation testing. Filters without the `DEFAULT` category, which implicit intents can't reach, are flagged and get a command that names the component.
* **MIME-Type Intent Detection**: Identify activities handling file-sharing and content intents (`ACTION_SEND`, `ACTION_VIEW` with MIME types) and generate targeted ADB commands.
* **Dangerous Permissions Audit**: Match declared `<uses-permission>` and `<uses-permission-sdk-23>` entries against 40+ Android runtime (dangerous) permissions, plus special-access permissions such as `SYSTEM_ALERT_WINDOW` and `MANAGE_EXTERNAL_STORAGE`, with their official Android descriptions and any `maxSdkVersion` limit.
* **Runnable Commands**: Every `adb` command carries the intent filter's action and categories, is quoted for both shells (a crafted name in a malicious APK can't inject commands), and notes when it can't work as is: protected broadcasts, background service limits, bound services.
* **Provider Vulnerability Analysis**: Generate SQLi test payloads (boolean, error-based and `sqlite_master` projection), path traversal commands (plain and URL-encoded), and detect `grantUriPermissions` and `path-permission` misconfigurations.
* **Config Analysis**: Detect security-relevant application flags such as `debuggable="true"`, `allowBackup="true"`, `usesCleartextTraffic="true"`, `sharedUserId`, and `testOnly="true"`, with review priorities that follow the app's `targetSdkVersion` and backup rules.
* **Network Security Config**: Read the app's network security config to report cleartext traffic, trusted user CAs (including in `debug-overrides`) and expired certificate pins, or apply the defaults for its `targetSdkVersion` when it has none.
* **Secrets, App Links, Task Hijacking**: Flag API keys and tokens in `<meta-data>`, list the `assetlinks.json` files behind `android:autoVerify`, and report `launchMode`, `taskAffinity` and `allowTaskReparenting` settings open to StrandHogg-style task hijacking.
* **FileProvider Paths**: Read the FileProvider path files and flag `<root-path>` and whole-directory shares.
* **Malware Triage**: Point out accessibility services, notification listeners, device admin receivers, SMS receivers, and requests to install packages or draw over other apps.
* **Intent Extras**: Read each component's code, straight from the APK's DEX files or from apktool's smali, for the extras it reads (`getStringExtra`, `getIntExtra`, Bundle getters after `getExtras()`, and the rest), and add them to every command (`--es`, `--ei`, `--ez`...).
* **Drozer and PoC Apps**: Generate Drozer commands for every component, deep link and provider, and a Kotlin snippet per component for a proof-of-concept app, with the `<queries>` and permissions its manifest needs (including declaring an undeclared permission first, for permission squatting).
* **Release Diff**: Compare two releases with `--diff old.apk new.apk`: components added to, removed from or changed in the attack surface, deep links, permissions, flags, and new or resolved findings. `--fail-on` then fails only on new findings.
* **Custom Permission Checks**: Read `<permission>` declarations and resolve the protection level of every permission guarding a component, so a component behind a `normal` permission (which any app can request) is flagged, and a custom permission the app uses but never declares is reported as a permission-squatting risk. System permissions such as `BIND_JOB_SERVICE` are recognized from the levels in the Android reference.
* **Review Priority**: Every finding is `REVIEW`, `CAUTION` or `INFO`: how soon it deserves a look, not how severe a vulnerability is. Components are sorted by it. The launcher activity and system-protected components are informational, and components of common SDKs (AndroidX, Firebase, Play services, Facebook...) are hidden unless asked for.
* **CI Reports**: JSON, SARIF (for GitHub code scanning), Markdown and HTML reports, and `--fail-on` to fail a pipeline step on findings of a given review priority.

## **🚀 Installation**

### Prerequisites
- Python 3.9+
- Optionally, [apktool](https://apktool.org/): not needed to scan an APK, but its output folders can be scanned too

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

### **1. Scan an APK**

```bash
$: AndroidManifestExplorer -f target_app.apk
```

The APK's `classes*.dex` files are read too, to find the intent extras each component reads: there's no need to decode it with apktool first.

`-f` also takes split-APK bundles (`.apks`, `.xapk`: the base APK is read), a binary `AndroidManifest.xml` unzipped from an APK (with `resources.arsc` and the `classes*.dex` files next to it, resources and extras are read too), or a decoded one. Android App Bundles (`.aab`) store the manifest as protobuf: build APKs from them with `bundletool` first.

### **2. Or scan apktool output**

```bash
$: apktool d target_app.apk -o output_dir
$: AndroidManifestExplorer -d output_dir
```

From a folder, the tool also reads `apktool.yml` (SDK levels and app version), `res/` (the network security config, FileProvider paths, and `@string`/`@bool` values), and the `smali*` folders for the intent extras (or the `classes*.dex` files, when decoded with `-s`). `-f output_dir/AndroidManifest.xml` does the same.

Extras are found where the code reads them with a constant key, in the component's class and its inner classes: a key built at runtime, or read in a helper class or a base class, isn't found. Neither is code that isn't in the APK's own DEX files: a packed app's, or a dynamic feature's in a split APK. DEX and smali give the same extras.

DEX files are treated as untrusted input: the work to follow their code, their size and their number are limited, far above what an app needs. When a file is damaged or a limit is reached, the scan continues and a note says that extras may be missing.

### **3. Compare two releases**

```bash
$: AndroidManifestExplorer --diff app-1.4.apk app-1.5.apk
```

Lists the components added to, removed from or changed in the attack surface (review priority, protection, permissions, how it's exported, whether it's enabled), deep links added and removed, requested and declared permissions, app flags and SDK levels, and the findings the new release added or resolved. The two inputs can be of any kind. Filters apply to both, and the report formats work too (`-o diff.json`, `.md`, `.html`; `.sarif` holds the new findings).

Several inputs can be scanned in one run, each with `-f` or `-d` or without an option; a report then holds all of them:

```bash
$: AndroidManifestExplorer app-v1.apk app-v2.apk -o report.json
```

Optionally save all findings to a JSON file:

```bash
$: AndroidManifestExplorer -f target_app.apk -o output.json
```

If running the script directly without installation:

```bash
$: python3 AndroidManifestExplorer.py -f target_app.apk
$: python3 AndroidManifestExplorer.py -f target_app.apk -o output.json
```

Other options:

| Option | Description |
|--------|-------------|
| `-f FILE` | A manifest (decoded or binary), APK, `.apks` or `.xapk` (repeatable) |
| `-d DIR` | An apktool output folder (repeatable) |
| `PATH ...` | Inputs of either kind without an option |
| `-o FILE` | Save the report to `FILE`. The format follows `--format`, else the extension (`.json`, `.sarif`, `.md`, `.html`), else JSON. `-o -` writes it to stdout instead of the terminal view |
| `--format json\|sarif\|md\|html` | Report format. Without `-o`, the report is written to stdout instead of the terminal view |
| `--fail-on review\|caution\|info` | Exit with status `3` if a finding has this review priority or a higher one (with `--diff`, a finding the new release added). `critical` and `warn`, the names before 4.0.0, still work for `review` and `caution` |
| `--diff OLD NEW` | Compare two releases instead of scanning |
| `--drozer` | Show Drozer commands in the terminal view (the reports always have them) |
| `--poc` | Show a Kotlin proof-of-concept snippet per component in the terminal view (the reports always have them) |
| `-q`, `--quiet` | Don't print the terminal view |
| `--no-color` | Print the terminal view without colors or styles |
| `--type TYPE[,TYPE]` | Only show these component types: `activity` (includes `activity-alias`), `activity-alias`, `service`, `receiver`, `provider` |
| `--only-unprotected` | Only show components any app can reach: no permission, or a `normal`-level one |
| `--exclude-prefix PREFIX` | Hide components whose class name starts with `PREFIX` (repeatable) |
| `--include-sdk` | Show components of common SDKs (AndroidX, Firebase, Play services...), hidden by default |
| `--min-sdk N`, `--target-sdk N` | Override the SDK levels found in `<uses-sdk>` or `apktool.yml` (apktool removes `<uses-sdk>` from the decoded manifest, so pass these if you scan a manifest copied out of its apktool folder) |
| `-V`, `--version` | Print the version and exit |
| `--debug` | Show the full traceback if something unexpected fails |

Exit status: `0` after a scan, `1` if an input can't be read (the others are still scanned and reported) or the report can't be written, `2` for invalid options, and `3` when `--fail-on` finds something. Errors are printed to stderr.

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
          AndroidManifestExplorer -f app/src/main/AndroidManifest.xml -o manifest.sarif -q --fail-on review
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: manifest.sarif
```

To fail a pull request only on what it adds, compare the release build with the last one:

```yaml
      - name: Compare with the last release
        run: AndroidManifestExplorer --diff last-release.apk app/build/outputs/apk/release/app-release.apk -o diff.md --fail-on caution
```

A source manifest doesn't include what libraries merge into it: to check the final one, scan the merged manifest that the build writes under `app/build/intermediates/`, or the apktool output of the release APK.

### **Use it from Python**

```python
import AndroidManifestExplorer as ame

result = ame.analyze("target_app.apk")                   # findings as a dict, nothing printed
print(result["summary"])                                  # components shown, findings per review priority
print(ame.format_report(result, "sarif"))                 # or "json", "md", "html"
```

`analyze()` reads every kind of input the command line does, and takes the filters as keyword arguments: `types`, `only_unprotected`, `exclude_prefixes` and `include_sdk`. `format_report()` also takes a list of results, or the result of `diff_results(old, new)`, which compares two `analyze()` results.

## **📊 Technical Output Overview**

The tool produces color-coded Rich terminal output organized into the following sections. Review priorities are shown in orange (`REVIEW`), yellow (`CAUTION`) and blue (`INFO`); red is kept for errors. On a 16-colour terminal, which has no orange, `REVIEW` is magenta.

### **App Findings**

A table of the findings that aren't about one exported component (those are shown in the component's panel), sorted by review priority, with the security context of each:

| Review Priority | Rule | Finding |
|----------|------|---------|
| REVIEW | `debuggable` | `debuggable="true"`: enables ADB debugging, data extraction, and RCE |
| REVIEW | `allow-backup` | `allowBackup="true"` in an app targeting SDK 30 or lower: `adb backup` copies its data. CAUTION from SDK 31, where only cloud backup and device transfer copy it, and a level lower again when `dataExtractionRules` or `fullBackupContent` limit what's backed up |
| REVIEW | `hardcoded-secret` | AWS keys, private keys, Stripe, Slack, GitHub, Google OAuth or Mapbox secrets in `<meta-data>`. CAUTION for Google API keys and Facebook client tokens, INFO for a long value under a name such as `api_token` |
| CAUTION | `cleartext-traffic` | Cleartext HTTP allowed: `usesCleartextTraffic="true"`, the network security config's base config, or the default for apps targeting SDK 27 or lower. INFO when it's allowed for some domains only |
| CAUTION | `user-certificates` | User-installed CAs trusted: by the network security config, or by default when targeting SDK 23 or lower. INFO when only `debug-overrides` trusts them and the app isn't debuggable |
| CAUTION | `expired-pin-set` | A `<pin-set>` past its `expiration` date, which Android no longer enforces |
| CAUTION | `task-hijacking` | `launchMode="singleTask"` or `allowTaskReparenting="true"` without `taskAffinity=""` (StrandHogg). INFO when `minSdkVersion` is 30 or higher (fixed in Android 11), and for a custom `taskAffinity` alone |
| CAUTION | `file-provider-root-path` | A FileProvider path file with `<root-path>`. `file-provider-broad-path` (INFO): a share of a whole directory (`path="."`) |
| CAUTION | `shared-user-id` | `sharedUserId`: app shares a Linux UID with other packages (privilege escalation risk) |
| INFO | `app-links` | `android:autoVerify` filters, with the `https://<host>/.well-known/assetlinks.json` file to check for each host |
| INFO | `network-security-config` | A network security config the tool couldn't read (an input without resources): review it |
| INFO | `test-only` | `testOnly="true"`: test or debug APK |
| INFO | malware triage | `accessibility-service`, `notification-listener`, `device-admin`, `sms-receiver` (with its priority), `install-packages` (`REQUEST_INSTALL_PACKAGES`), `overlay-permission` (`SYSTEM_ALERT_WINDOW`). Tagged `malware-triage` in SARIF |

Defaults that depend on `targetSdkVersion` are only applied when it's known (from the manifest, `apktool.yml`, or `--target-sdk`).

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

One panel per exported or implicitly-exported component, color-coded by type and sorted by review priority. The permission shown is the one Android enforces: the component's own `android:permission`, or the `<application android:permission>` it inherits (marked `(from <application>)`), with where it is defined and who can hold it.

Each panel starts with the component's **exposure**, who can reach it, and gets a review priority from the weakest permission that guards it (for providers, the weaker of the read and write sides). Other findings about the component follow as **context**:

| Review Priority | When |
|----------|------|
| REVIEW | No permission (`NONE (No permission required)`), or a `normal`-level one |
| CAUTION | A `dangerous` or special-access permission, a custom permission the app doesn't declare, or one whose level is unknown |
| INFO | A `signature` permission, a system permission such as `BIND_JOB_SERVICE` (labelled `system-protected`), or the launcher activity when it has no other intent filters |

Components of common SDKs and support libraries are hidden by default, with a count at the end of the section; `--include-sdk` shows them, labelled `SDK`. The app's own package is never treated as an SDK. Disabled components (`android:enabled="false"`) are shown a review priority lower and labelled `disabled`: other apps can't enable them, but the app itself can at runtime.

* 🟢 **Activities** (`am start -n`) — shows protecting permission, intent-filter actions/categories/MIME types, deep links with ready-to-run ADB commands, and MIME-type-only intents (e.g. `ACTION_SEND image/*`). Deep-link commands are quoted for both the host and the device shell, so URIs containing `?`, `&` or `'` arrive intact: `adb shell "am start -W -a android.intent.action.VIEW -d '<uri>' <package>"`.
* 🔵 **Services** (`am startservice -n`, and `am start-foreground-service -n`) — shows protecting permission and trigger commands.
* 🟣 **Receivers** (`am broadcast -n`) — shows protecting permission and a trigger command per action, marking the protected broadcasts only the system may send (`BOOT_COMPLETED`, `SMS_RECEIVED` and the rest of the platform's `<protected-broadcast>` list).
* 🩵 **Providers** (`content query --uri`) — shows the read and write permissions separately (`android:readPermission` / `android:writePermission`, each falling back to `android:permission` and then to the application's), so a provider protected for reading but writable by any app stands out. Generates six payloads per authority:
  - Plain query: `adb shell "content query --uri content://<authority>/"`
  - SQLi tests: `--where '1=1'`; `--where "'"`, whose SQL syntax error shows the input reaches the query unsanitized; and `--projection '* FROM sqlite_master--'`, which lists the database's tables
  - Path traversal tests: `content read` of the app's default SharedPreferences file through `../` segments, and again with them URL-encoded (`..%2F`) for providers that decode the path, such as with `Uri.getLastPathSegment()`
  - Warns if `grantUriPermissions="true"` is set or `<path-permission>` elements are present.

Every panel also lists the **extras** the component reads, when the input has its code (an APK, or an apktool folder). With `--drozer`, panels show **Drozer** commands: `app.activity.start`, `app.service.start` or `app.broadcast.send` with the component, action, categories and extras, `app.activity.start --data-uri` for deep links (naming the component, since Drozer can't limit an implicit intent to one package), and for providers `app.provider.query` (plain, `--selection "'"` and a `sqlite_master` projection), `app.provider.read` with path traversal, and `scanner.provider.injection` and `scanner.provider.traversal`. With `--poc`, they show a **Kotlin snippet** for a proof-of-concept app: an explicit intent with the action, categories and extras (or a `contentResolver.query()` for a provider), and the lines its manifest needs: `<queries>` for package visibility, and `<uses-permission>` for the permission guarding the component, or a `<permission>` declaration first when the app doesn't declare it.

#### About the `adb` commands

Commands name the component explicitly (`-n`), so they reach it even when no intent filter would match, and add each filter's action (`-a`) and categories (`-c`), since components often check the action they receive. Activity filters with `<data>` get deep link commands instead. Names are quoted for the host shell and the device shell, so class names such as `Outer$Inner` arrive intact.

Where a command can't work as printed, the panel says why:

* **Protected broadcasts**: only the system may send them; `adb shell` gets a `SecurityException`, so run the command as root (on an emulator, for example). When every action of a receiver is protected, an extra command without an action is printed: it reaches the receiver, but receivers that check the action ignore it.
* **Services**: from Android 8, `am startservice` (and Drozer's `app.service.start`) fails while the app is in the background; open the app first or use `am start-foreground-service`, after which the app crashes unless the service calls `startForeground()` in time. Services that only allow binding can't be reached from `adb`: bind to them from a test app.
* **`adb shell` isn't another app.** Commands run as the shell user (uid 2000), which holds many permissions apps can't get, such as `DUMP` and `INTERACT_ACROSS_USERS`, and lacks others. A command that works from `adb` shows the component can be reached, not that another app could reach it: for that, check the component's permission in the panel (who can hold it) or send the intent from a test app. Panels of protected components carry this reminder. For a provider behind a permission the shell and Drozer's agent don't hold, the panel also warns that the commands will fail with `Permission Denial` and that Drozer's scanners then report "Not Vulnerable" without having tested anything.

### **JSON Output Schema**

`-o report.json` (or `-o -`) saves the findings as JSON. This is the output for [`sample/AndroidManifest.xml`](sample/AndroidManifest.xml), shortened to two findings and two components; [`sample/output.json`](sample/output.json) has all of it:

```json
{
  "schema_version": 3,
  "tool": {
    "name": "AndroidManifestExplorer",
    "version": "4.1.0"
  },
  "package": "com.manifestexploitable.app",
  "app_version": {
    "code": null,
    "name": null
  },
  "input": {
    "kind": "xml",
    "resources": false,
    "smali": false,
    "dex": false
  },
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
    "requested": [
      "android.permission.CAMERA",
      "android.permission.READ_SMS",
      "android.permission.RECORD_AUDIO",
      "android.permission.ACCESS_FINE_LOCATION",
      "android.permission.READ_CONTACTS",
      "android.permission.WRITE_EXTERNAL_STORAGE",
      "android.permission.INTERNET",
      "android.permission.VIBRATE"
    ],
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
    "components": 12,
    "review": 10,
    "caution": 4,
    "info": 5,
    "hidden": {
      "sdk": 1
    }
  },
  "findings": [
    {
      "rule_id": "debuggable",
      "review_priority": "review",
      "message": "Potential data extraction and RCE.",
      "flag": "debuggable",
      "value": true,
      "line": 25
    },
    {
      "rule_id": "normal-permission",
      "review_priority": "review",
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
      "enabled": true,
      "review_priority": "review",
      "protection": "normal",
      "rule_id": "normal-permission",
      "message": "Protected by com.manifestexploitable.app.ACCESS_ACCOUNTS, a normal-level permission: any app that requests it can start it.",
      "sdk": false,
      "launcher": false,
      "line": 73,
      "permission": "com.manifestexploitable.app.ACCESS_ACCOUNTS",
      "permission_source": "component",
      "intent_filters": [],
      "adb_command": "adb shell \"am start -n com.manifestexploitable.app/com.manifestexploitable.app.AdminPanelActivity\"",
      "adb_commands": [
        "adb shell \"am start -n com.manifestexploitable.app/com.manifestexploitable.app.AdminPanelActivity\""
      ],
      "command_notes": [
        "Needs com.manifestexploitable.app.ACCESS_ACCOUNTS. adb shell (uid 2000) holds some permissions apps can't get and lacks others, and Drozer's agent holds only its own, so neither shows what another app can do."
      ],
      "drozer_commands": [
        "run app.activity.start --component com.manifestexploitable.app com.manifestexploitable.app.AdminPanelActivity"
      ],
      "poc_kotlin": "// PoC: start com.manifestexploitable.app.AdminPanelActivity from another app. Kotlin, inside an Activity of the PoC app.\n// Imports: android.content.Intent\n// The PoC app's AndroidManifest.xml needs:\n//   <queries><package android:name=\"com.manifestexploitable.app\" /></queries>\n//   <uses-permission android:name=\"com.manifestexploitable.app.ACCESS_ACCOUNTS\" />\nval intent = Intent().apply {\n    setClassName(\"com.manifestexploitable.app\", \"com.manifestexploitable.app.AdminPanelActivity\")\n}\nstartActivity(intent)"
    },
    {
      "type": "provider",
      "name": "com.manifestexploitable.app.UserDataProvider",
      "exported_reason": "explicit",
      "enabled": true,
      "review_priority": "review",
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
      "adb_command": "adb shell \"content query --uri content://com.manifestexploitable.app.userdata/\"",
      "sqli_test": "adb shell \"content query --uri content://com.manifestexploitable.app.userdata/ --where '1=1'\"",
      "lfi_test": "adb shell \"content read --uri content://com.manifestexploitable.app.userdata/../../../../../../../../data/data/com.manifestexploitable.app/shared_prefs/com.manifestexploitable.app_preferences.xml\"",
      "commands": [
        {
          "authority": "com.manifestexploitable.app.userdata",
          "adb_command": "adb shell \"content query --uri content://com.manifestexploitable.app.userdata/\"",
          "sqli_test": "adb shell \"content query --uri content://com.manifestexploitable.app.userdata/ --where '1=1'\"",
          "sqli_error_test": "adb shell \"content query --uri content://com.manifestexploitable.app.userdata/ --where \\\"'\\\"\"",
          "sqli_projection_test": "adb shell \"content query --uri content://com.manifestexploitable.app.userdata/ --projection '* FROM sqlite_master--'\"",
          "lfi_test": "adb shell \"content read --uri content://com.manifestexploitable.app.userdata/../../../../../../../../data/data/com.manifestexploitable.app/shared_prefs/com.manifestexploitable.app_preferences.xml\"",
          "lfi_encoded_test": "adb shell \"content read --uri content://com.manifestexploitable.app.userdata/..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fdata%2Fdata%2Fcom.manifestexploitable.app%2Fshared_prefs%2Fcom.manifestexploitable.app_preferences.xml\"",
          "drozer": [
            "run app.provider.query content://com.manifestexploitable.app.userdata/",
            "run app.provider.query content://com.manifestexploitable.app.userdata/ --selection \"'\"",
            "run app.provider.query content://com.manifestexploitable.app.userdata/ --projection \"* FROM sqlite_master--\"",
            "run app.provider.read content://com.manifestexploitable.app.userdata/../../../../../../../../data/data/com.manifestexploitable.app/shared_prefs/com.manifestexploitable.app_preferences.xml",
            "run scanner.provider.injection -a content://com.manifestexploitable.app.userdata/",
            "run scanner.provider.traversal -a content://com.manifestexploitable.app.userdata/"
          ]
        }
      ],
      "command_notes": [
        "Needs com.manifestexploitable.app.ACCESS_ACCOUNTS. adb shell and Drozer's agent usually don't hold it, so these commands fail with Permission Denial, and Drozer's scanners then report 'Not Vulnerable' without having tested. A PoC app that requests the permission can, if its level allows (see the PoC snippet)."
      ],
      "poc_kotlin": "// PoC: query com.manifestexploitable.app.UserDataProvider from another app. Kotlin, inside an Activity of the PoC app.\n// Imports: android.net.Uri, android.util.Log\n// The PoC app's AndroidManifest.xml needs:\n//   <queries><package android:name=\"com.manifestexploitable.app\" /></queries>\n//   <uses-permission android:name=\"com.manifestexploitable.app.ACCESS_ACCOUNTS\" />\nval uri = Uri.parse(\"content://com.manifestexploitable.app.userdata/\")\ncontentResolver.query(uri, null, null, null, null)?.use { cursor ->\n    while (cursor.moveToNext()) {\n        val row = (0 until cursor.columnCount).joinToString {\n            \"${cursor.getColumnName(it)}=${runCatching { cursor.getString(it) }.getOrNull()}\"\n        }\n        Log.d(\"PoC\", row)\n    }\n}"
    }
  ]
}
```

Fields worth knowing:

| Key | Meaning |
|-----|---------|
| `schema_version` | Version of this structure: `3` since AndroidManifestExplorer 4.0.0. It changes when a key is renamed, removed or changes type |
| `summary` | Number of components shown, findings per review priority (`review`, `caution`, `info`), and components hidden by each filter (`sdk`, `prefix`, `type`, `protected`) |
| `findings` | One entry per finding, highest review priority first: `rule_id`, `review_priority` (`review`, `caution`, `info`), `message` (the security context), what it concerns (a `component` and its `type`, an app `flag`, or a `subject` such as `meta-data <name>` or `@xml/network_security_config`), its `value`, the resource `file` when it comes from one, and the `line` |
| `permissions.requested` | Every permission the app requests, in manifest order |
| `permissions.declared` | The app's `<permission>` elements, with `protectionLevel` as written and `protection`, the level it maps to |
| `permissions.used` | Every permission guarding a component shown: `origin` (`app`, `system` or `undeclared`), level and the components it protects |
| `input` | The kind of input (`xml`, `apktool`, `binary-xml`, `apk`, `apks`, `xapk`, `bundle`), and whether its resources (`resources`) and code (`smali` or `dex`) could be read |
| `app_version` | `versionCode` and `versionName`, from the manifest or `apktool.yml` |
| `sdk` | `minSdkVersion`, `targetSdkVersion` and where they were read from (`uses-sdk`, `apktool.yml`, `command line`) |
| `special_permissions`, `permission_max_sdk` | Special-access permissions requested, and any `android:maxSdkVersion` limits |
| `exported_reason` | Why a component is reachable: `explicit`, `intent-filter` or `sdk-default` |
| `review_priority`, `protection`, `rule_id`, `message` | The component's exposure: who can reach it. `protection` is the weakest permission guarding it: `none`, `normal`, `undeclared`, `dangerous`, `appop` (special access), `unknown` or `signature` |
| `enabled`, `sdk`, `launcher`, `line` | Whether the component is enabled in the manifest, belongs to a common SDK, or is a launcher activity, and its line in the manifest |
| `adb_commands`, `command_notes` | Every command that reaches the component, and why some of them may not work as printed. `adb_command` is the first |
| `extras` | Only when the input has the app's code: the extras the component reads, each with `name`, `type` (`String`, `int`, `Parcelable`...) and `source`: the smali file and line, or the DEX file, class and method (`classes2.dex:com.example.SyncService.onStartCommand`) |
| `drozer_commands`, `poc_kotlin` | Drozer commands for the component, and the Kotlin PoC snippet. Providers have their Drozer commands in `commands[].drozer`, deep links in `deep_links[].drozer_command` |
| `permission`, `permission_source` | The enforced permission and whether it is the component's own or inherited from `<application>` |
| `readPermission`, `writePermission` | Providers only: `null` on one side means any app can read or write |
| `authorities`, `commands` | Providers only: every authority, with its commands: `adb_command`, `sqli_test`, `sqli_error_test`, `sqli_projection_test`, `lfi_test`, `lfi_encoded_test` (`adb_command`, `sqli_test` and `lfi_test` at the top level repeat the first authority's) |
| `deep_links[].test_uri` | A concrete URI matching the declared pattern; `uri` is the pattern as declared |
| `deep_links[].has_default_category` | `false` means implicit intents can't reach the filter, so the command names the component |
| `deep_links[].auto_verify`, `assetlinks_url` | Whether the filter has `android:autoVerify="true"`, and for its `https` hosts the `assetlinks.json` Android checks |

Changes in schema 3 (4.0.0): findings are review priorities, observations to validate rather than vulnerability severities. Nothing else changed in the analysis: every finding keeps its level.

| Before (schema 2) | Schema 3 |
|---|---|
| `severity` on findings, components and diff entries | `review_priority` |
| `critical` | `review` |
| `warn` | `caution` |
| `info` | `info` |
| `summary.critical`, `summary.warn` (and the diff's `findings_added`) | `summary.review`, `summary.caution` |
| `severity` in a diff's `changes` | `review_priority` |
| SARIF `security-severity` scores (9.0 / 5.0 / 2.0) | removed; levels are `warning` (review), `note` (caution, info), and each rule and result has a `review-priority` property |
| `--fail-on critical` / `--fail-on warn` | `--fail-on review` / `--fail-on caution` (the old names still work, with a deprecation note on stderr) |

For a `jq` filter, `select(.severity == "critical")` becomes `select(.review_priority == "review")`.

Additions in 4.1.0, still schema 3: `input.dex`, and `extras` when scanning an APK, an `.apks` or `.xapk` bundle or an unzipped APK. The commands and PoC snippets of those inputs now send the extras, as an apktool folder's did. Extras are followed through branches, so some keys found in smali can differ from 4.0.0's.

Additions in 3.0.0, still schema 2: `app_version`, `input.smali`, `permissions.requested`, and on components `extras` (with smali), `drozer_commands`, `poc_kotlin`, `commands[].drozer` and `deep_links[].drozer_command`. Nothing was renamed or removed.

`--diff` writes a different object, with `"kind": "diff"`: `old` and `new` (package and `app_version`), `summary` (counts), `components` (`added`, `removed`, and `changed` with each field's `[old, new]` values), `deep_links`, `permissions` (`requested` and `declared`), `app_flags` and `sdk` (changed values as `[old, new]`), and `findings` (`added` and `removed`, as in a scan).

Additions in 2.4.0, still schema 2: `input`; components' `enabled`, `adb_commands` and `command_notes`; the new provider commands; `auto_verify` and `assetlinks_url` on deep links; findings' `subject`, `value` and `file`. Disabled components are now listed instead of skipped, the commands are quoted for both shells, and the levels of some findings follow `targetSdkVersion`, so a finding's level (`review_priority` since schema 3) can differ from its rule's default. With several inputs the JSON report is a list of these objects, and the SARIF report has one run with all their results.

Changes in schema 2 (2.3.0) from the earlier output: `app_flags` and `grantUriPermissions` hold booleans instead of `"true"`/`"false"` strings, components are sorted by level, SDK components are left out unless `--include-sdk` is given, and `schema_version`, `tool`, `permissions`, `summary`, `findings` and the per-component exposure fields are new.

The other formats carry the same findings: `.sarif` for code scanning (each finding points at its line in the manifest, or in the resource file it comes from), `.md` for a report to read or attach to a pull request, and `.html` for the terminal view as a standalone page.

### **Preview**

![Preview Image](https://raw.githubusercontent.com/mateofumis/AndroidManifestExplorer/refs/heads/main/assets/preview.png)

## **🧪 Development**

```bash
$: pip install -e ".[test]"
$: pytest
```

`sample/AndroidManifest.xml` is the reference manifest: the tests check that its output matches `sample/output.json`. When a change alters the output on purpose, regenerate it with `AndroidManifestExplorer -f sample/AndroidManifest.xml -q -o sample/output.json` and review the diff.

`tests/fixtures/checks/` is an apktool folder with one case of each check, and `tests/fixtures/checks.apk` is built from it with `apktool b`; the tests check that both give the same result. Rebuild the APK when the folder changes (see `tests/test_apk.py`).

Releases are published to PyPI by GitHub Actions when a `v*` tag matching the version in `AndroidManifestExplorer.py` is pushed.

## **⚖️  Disclaimer**

This tool is intended for professional security research and authorized penetration testing only. Unauthorized use against systems without prior written consent is strictly prohibited and may violate local and international laws. The developer assumes no liability for misuse or damage caused by this utility.
