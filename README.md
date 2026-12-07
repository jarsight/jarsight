# Jarsight

**See what's inside the jar.** · [jarsight.dev](https://jarsight.dev)

Jarsight is a free and open source security scanner for Android apps. Point it
at an APK and it reports:

- the **libraries and versions** inside it (a software bill of materials),
- their **known vulnerabilities**,
- **insecure manifest settings** (debuggable builds, cleartext traffic,
  exported components, trust in user-installed CAs...),
- **hard-coded secrets** such as cloud and payment API keys,
- embedded **tracking SDKs**, and what data they are known to send.

It is a single static binary with no runtime dependencies, designed to run on
a laptop during an audit or as a step of a CI pipeline, with output for
humans (table), machines (JSON), GitHub code scanning (SARIF 2.1.0) and SBOM
tools such as OWASP Dependency-Track (CycloneDX 1.6).

> The name joins *jar*, the archive format APKs descend from, and *sight*:
> it looks inside the package.

> [!WARNING]
> **Alpha.** Jarsight is in early testing: expect false positives and missed
> libraries, and rule IDs and the JSON format may still change. Try it on
> your apps and [tell us what it got wrong](https://github.com/jarsight/jarsight/issues/new/choose).
> Never attach APKs of apps you do not own, or reports with secrets, to a
> public issue; see [SECURITY.md](SECURITY.md) for private reports.

## Contents

- [Install](#install)
- [Usage](#usage)
- [GitHub Actions](#github-actions)
- [What leaves your machine](#what-leaves-your-machine)
- [What Jarsight checks](#what-jarsight-checks)
- [Limitations](#limitations)
- [Responsible use](#responsible-use)
- [Data sources and attribution](#data-sources-and-attribution)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Install

Download the archive for your system from the
[releases page](https://github.com/jarsight/jarsight/releases), check it
against the `checksums.txt` file of the release, and put `jarsight` in your
`PATH`:

```sh
gh attestation verify jarsight_*_linux_amd64.tar.gz --repo jarsight/jarsight   # optional: built by our CI
sha256sum --ignore-missing -c jarsight_*_checksums.txt
tar xzf jarsight_*_linux_amd64.tar.gz jarsight
./jarsight version
```

Or build from source with [Go](https://go.dev/dl/) 1.27.4 or later:

```sh
git clone https://github.com/jarsight/jarsight.git
cd jarsight
make build          # or: CGO_ENABLED=0 go build ./cmd/jarsight
./jarsight version
```

Or build a container image (requires Docker with BuildKit) and scan an APK in
the current directory:

```sh
docker build -t jarsight .
docker run --rm -v "$PWD:/work:ro" jarsight scan app.apk
```

The image is based on distroless `static`, runs as an unprivileged user and
contains only the binary, CA certificates and the license notices.

## Usage

```sh
jarsight scan app.apk                                   # table on the terminal
jarsight scan -f json -o report.json app.apk            # full machine-readable report
jarsight scan -f sarif -o jarsight.sarif app.apk         # GitHub code scanning
jarsight scan -f cyclonedx -o sbom.cdx.json app.apk     # SBOM for Dependency-Track
jarsight db update && jarsight scan --offline app.apk  # local vulnerability database, no network
jarsight scan --severity high --exit-code 1 app.apk     # fail a CI job on HIGH or CRITICAL
jarsight scan base.apk split_config.arm64_v8a.apk       # base APK and its splits
jarsight scan app.apks                                  # bundle: .apks (bundletool), .xapk, .apkm
jarsight scan app-release.aab                           # Android App Bundle, as uploaded to Google Play
jarsight scan --mapping mapping.txt app-release.apk     # obfuscated build with its R8 mapping
```

Apps installed from Google Play are usually split into a base APK and
configuration splits (native libraries per ABI, languages, densities).
Give them all to scan the whole app: pull them from a device with
`adb shell pm path <package>` and `adb pull`, or pass the bundle file that
holds them. Paths in the report then start with the APK's name, such as
`split_config.arm64_v8a.apk!lib/arm64-v8a/libcrypto.so`. Manifest and
signature checks run on the base APK; a split signed with a different
certificate gets a warning.

### Android App Bundles (AAB)

An `.aab` is what a build uploads to Google Play, which turns it into the
APKs users install. Jarsight scans it directly, with the same checks as an
APK: the base module and any dynamic feature or asset pack modules. Paths in
the report are paths in the bundle, such as `base/dex/classes.dex` or
`base/manifest/AndroidManifest.xml`.

What differs from an APK:

- The bundle's signature belongs to the upload key. Google Play re-signs the
  APKs it delivers with the app signing key, so the APK signature checks
  (`JRS-SIGN-*`) are not run; the upload certificate is still shown.
- The Android Gradle plugin stores two files in the bundle for Google Play,
  and Jarsight uses both when they are there:
  - the list of Maven libraries resolved for the build, with exact versions
    (`BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb`).
    These components carry the evidence method `bundle-dependencies`. They
    are what the build declared: R8 may have removed some or all of a
    library's code from the app;
  - the R8 mapping (`BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map`),
    used as described below.

### Obfuscated apps (R8 mapping)

Release builds are usually shrunk and obfuscated by R8, which renames
classes (`okhttp3.OkHttpClient` becomes `a.b`). Renamed classes cannot be
matched against library packages or tracker signatures. The build writes the
renaming to a mapping file (`app/build/outputs/mapping/release/mapping.txt`);
give it with `--mapping` and Jarsight matches classes under their original
names. App bundles carry their own mapping, used automatically.

R8 records an ID of the mapping in the DEX files it produces. Jarsight checks
that the mapping has the same ID as the app: a mapping file of another build
is refused with an error (a bundle's own mapping of another build is ignored,
with a warning), and when the ID cannot be checked (ProGuard, old R8
versions) the mapping is used with a warning. The report says which mapping
was used and whether it was verified (`target.mapping` in JSON).

The mapping only changes class names: libraries already found by their
`META-INF/*.version` files or version strings are found with or without it.
It helps with the libraries recognized by their packages and with trackers.

| Flag | Meaning |
|---|---|
| `-f`, `--format` | `table` (default), `json`, `sarif` or `cyclonedx` |
| `-o`, `--output` | write the report to a file (created with mode 0600) instead of stdout |
| `-s`, `--severity` | minimum severity to report: `UNKNOWN` (default, everything), `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`; findings at that level **or above** are reported |
| `--exit-code` | exit code to return when findings at or above `--severity` are reported (default `0`) |
| `--offline` | make no network requests: look up vulnerabilities in the [offline database](#offline-vulnerability-database) |
| `--db-dir` | directory of the offline database (default: the user cache directory) |
| `--config` | [configuration file](#configuration-file) (default: `.jarsight.yaml` in the current directory, if present) |
| `--list-components` | table format: list every detected component (by default the table only counts them) |
| `--show-warnings` | table format: list the scan warnings (by default the table only counts them) |
| `--ignore-rule` | leave out the findings of these rule, advisory or CVE IDs once you have reviewed and accepted them, e.g. `--ignore-rule JRS-MANIFEST-006,CVE-2021-0341` (repeatable). The report says how many findings were left out |

Exit codes: `0` success, `1` error (unreadable file, not an APK, failed
vulnerability lookup...), or the value of `--exit-code` when findings remain
after the severity filter.

Environment variables:

| Variable | Meaning |
|---|---|
| `NO_COLOR` | disable colors in the table output ([no-color.org](https://no-color.org)) |
| `JARSIGHT_CACHE_DIR` | where vulnerability records and the offline database are kept (default: the user cache directory, e.g. `~/.cache/jarsight`) |
| `JARSIGHT_OSV_URL` | base URL of an OSV API mirror (default `https://api.osv.dev`) |
| `JARSIGHT_OSV_EXPORT_URL` | base URL of a mirror of the OSV.dev data exports, for `jarsight db update` (default `https://osv-vulnerabilities.storage.googleapis.com`) |

### Configuration file

Options that every run of a project shares can live in `.jarsight.yaml`
(or `.jarsight.yml`) in the directory Jarsight runs from, or in the file
given with `--config`. Flags given on the command line take precedence over
the file, and unknown keys are an error, so a typo does not silently drop an
option. Relative paths are relative to the file.

```yaml
format: sarif
output: jarsight.sarif
severity: high
exit-code: 1
offline: true          # use the offline vulnerability database
db-dir: .jarsight-db   # where "jarsight db update" put it
mapping: app/build/outputs/mapping/release/mapping.txt
ignore:
  - JRS-MANIFEST-008   # an ID alone
  - id: CVE-2021-0341
    reason: the vulnerable code is never called, see ticket 42
    expires: 2027-03-01  # reported again from 2027-03-02
```

`ignore` entries add to `--ignore-rule`. Give each one a reason, for whoever
reviews the project next; with `expires`, the finding comes back after that
day, with a warning, so that accepted risks are reviewed again.

### Offline vulnerability database

`jarsight db update` downloads the vulnerability data of
[OSV.dev](https://osv.dev) for Maven (about 10 MB, a few seconds) and keeps
it in the user cache directory. `jarsight scan --offline` then looks up
vulnerabilities in it without any network access, with the same results as
the online lookup. Add npm, for the plugins of Cordova apps, with
`jarsight db update --ecosystem Maven,npm` (about 250 MB to download, 25 MB
on disk). Later runs of `jarsight db update` refresh the ecosystems already
there.

```sh
jarsight db update                 # Maven
jarsight db status                 # what it holds and how old it is
jarsight scan --offline app.apk
```

Scans warn when the database is more than a week old, and when the app has
Cordova plugins but the database has no npm data. Without a database,
`--offline` scans go on without checking libraries for vulnerabilities, and
say so. The database is checked when it is read: a damaged one fails the
scan. In CI, keep it between runs with your CI's cache (for example
`actions/cache` on the directory given with `--db-dir`) and update it once a
day.

The data comes from OSV.dev and is downloaded to your machine, never bundled
with Jarsight; its sources keep their licenses (CC-BY 4.0 for the GitHub
Advisory Database), and reports credit them.

## GitHub Actions

The [Jarsight APK scan action](https://github.com/marketplace/actions/jarsight-apk-scan)
installs a verified release, scans your APK, uploads the findings to
**Security → Code scanning** and can fail the build:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      # ... build your app
      - uses: jarsight/action@v1
        with:
          app: app/build/outputs/apk/release/app-release.apk
          fail-on: high
          sbom-file: jarsight.cdx.json
```

See [jarsight/action](https://github.com/jarsight/action) for every input.
In other CI systems, run the binary with `--format sarif` or
`--format cyclonedx` and `--exit-code`, as shown above.

## What leaves your machine

Jarsight analyzes the APK locally. The **only** network access is the
vulnerability lookup in [OSV.dev](https://osv.dev), and for it Jarsight sends
**only the ecosystem, name and version of each detected Maven library and
Cordova plugin**, for example:

```json
{"package": {"ecosystem": "Maven", "name": "com.squareup.okhttp3:okhttp"}, "version": "3.12.0"}
```

followed by requests for the details of the advisories OSV returns (by
advisory ID). The APK, its package name, its hash, the secrets found in it
and the rest of the results are **never** sent anywhere. Details are cached
locally, so repeated scans download only what changed.

With `--offline`, Jarsight makes no network requests at all: vulnerabilities
are looked up in the [offline database](#offline-vulnerability-database),
whose download (`jarsight db update`) sends nothing about your apps.
JavaScript libraries are checked with the Retire.js data built into the
binary in both modes.

If the lookup fails, the scan fails instead of producing a report that looks
clean; use `--offline` to scan without it.

## What Jarsight checks

The [documentation](https://jarsight.dev/docs/rules/) explains every rule:
its severity, what it detects, why it matters and how to fix it. Each
finding in a report links to its rule (`help` in JSON, `helpUri` in SARIF).
How severities are assigned is explained in
[Severities](https://jarsight.dev/docs/severities/).

For audits, every finding is mapped to the
[OWASP Mobile Application Security](https://mas.owasp.org) project: the
MASVS controls it fails, the MASWE weaknesses it is an instance of and, where
one matches, the MASTG test the rule automates (`mas` in JSON, tags in SARIF,
a line in the table). Jarsight is a static scanner: a clean report covers
only its own checks and does not mean a MASVS control is met.

### Manifest

| Rule | Finding |
|---|---|
| `JRS-MANIFEST-001` | Application is debuggable |
| `JRS-MANIFEST-002` | Application data can be backed up |
| `JRS-MANIFEST-003` | Cleartext (HTTP) traffic permitted, by attribute, by network security configuration or by default on old target SDKs |
| `JRS-MANIFEST-004` | Exported activity, service, receiver or provider not protected by a permission (including implicit exports through intent filters) |
| `JRS-MANIFEST-005` | Supports Android versions older than 7.0 |
| `JRS-MANIFEST-006` | User-installed CAs trusted (network security configuration or platform defaults) |
| `JRS-MANIFEST-007` | Application is a test build (`android:testOnly`) |
| `JRS-MANIFEST-008` | Activities open to task hijacking (StrandHogg) on Android 10 and older: `launchMode="singleTask"` or task reparenting with a task affinity (hardening: needs malware on the device and a user fooled by a fake screen) |
| `JRS-MANIFEST-009` | Opts out of scoped storage (`requestLegacyExternalStorage` with `targetSdkVersion` 29) |
| `JRS-MANIFEST-010` | Web links (`http`/`https` deep links) to named hosts without `android:autoVerify`, on apps that run on Android 11 and older |

The checks follow Android's actual defaults for the app's `minSdkVersion` and
`targetSdkVersion`, and resolve resource references through
`resources.arsc`. Version-dependent issues are reported only when the app can
run on an affected Android version.

Reports also list the permissions the app requests (`target.permissions`),
marking for review the dangerous ones (location, camera, contacts, SMS...) and
those that give special access (draw over other apps, install apps, all
files, list of installed apps).

### Signature

Jarsight reads the signatures of every scheme (v1 in `META-INF/`, v2, v3
and v3.1 in the APK Signing Block) and reports the schemes used and each
signer's certificate: subject, SHA-256 fingerprint (as `apksigner` and Google
Play show it), key type and size, and validity. Comparing fingerprints tells
whether two APKs come from the same signer. It does not verify the
signatures; use `apksigner verify` for that.

| Rule | Finding |
|---|---|
| `JRS-SIGN-001` | Signed with the Android debug certificate |
| `JRS-SIGN-002` | Signed only with the v1 (JAR) scheme, exposed to Janus (CVE-2017-13156) on unpatched Android 5.0–8.0 |
| `JRS-SIGN-003` | Weak signing key (RSA or DSA under 2048 bits, EC under 224) |
| `JRS-SIGN-004` | v1-only signature using MD5 or SHA-1 |
| `JRS-SIGN-005` | Expired signing certificate |

### Cleartext URLs

`JRS-NETWORK-001` lists the servers the app may reach over plain HTTP: hosts of
`http://` URLs found in its code (DEX files, the manifest, and the JavaScript
and HTML of hybrid apps) that its network security policy does not block,
following the network security configuration as Android does (most specific
`domain-config`, then `base-config`, then the defaults of the target SDK).

Libraries are full of `http://` links that are never fetched, so these are
left out: links in string resources and other assets (opened in a browser),
links in JavaScript comments, local and reserved addresses, XML namespaces,
schemas, specifications, licenses, app store pages, and documentation sites
that libraries mention in their messages. Some reported
URLs may still be unused: check where they are used.

### Native libraries

Every shared library under `lib/<abi>/` is checked for the exploit mitigations
of its build, as [checksec](https://github.com/slimm609/checksec) does. Each
rule gives one finding that lists the libraries failing it.

| Rule | Finding |
|---|---|
| `JRS-NATIVE-001` | Executable stack (`PT_GNU_STACK`) |
| `JRS-NATIVE-002` | Writable and executable segment |
| `JRS-NATIVE-003` | Text relocations (code not position independent) |
| `JRS-NATIVE-004` | No RELRO, in libraries that have relocations |
| `JRS-NATIVE-005` | No stack canaries in a library that calls C buffer functions (`memcpy`, `strcpy`, `sprintf`...) |

Libraries written in Go, Rust or Dart are not checked for stack canaries, nor
is the NDK's own C++ runtime (`libc++_shared.so`), which app developers
cannot rebuild. `_FORTIFY_SOURCE` is not checked: with Android's libc, a
fortified library often has no `__*_chk` calls, so their absence proves
nothing.

### Libraries

Versions are read from `META-INF/*.version` files, `*.properties` files,
version strings in DEX code (e.g. OkHttp, Bouncy Castle, ExoPlayer, Media3)
and in native libraries (e.g. OpenSSL, SQLite, zlib, libpng, libcurl, expat).
Each component gets a package URL (PURL), and native libraries a CPE, plus
the evidence of where it was found and with what confidence. Every detection
rule in [`data/libraries.json`](data/libraries.json) records the real
artifact it was verified against.

Many libraries leave no version string in the APK (Glide, Gson, jsoup,
Guava, RxJava, Retrofit...). Jarsight recognizes about 50 of them by the Java
packages of their classes, with the rules in
[`data/library-packages.json`](data/library-packages.json), and lists them in
the SBOM without a version. Without a version they cannot be checked for
vulnerabilities, but they show what the app contains. Apps that obfuscate
package names (R8's `-repackageclasses`) are covered only when their mapping
is given (see [Obfuscated apps](#obfuscated-apps-r8-mapping)).

### Hybrid apps (Cordova, Capacitor, Ionic...)

Apps built with web technologies keep most of their code as JavaScript files
in `assets/`. Jarsight recognizes the JavaScript libraries among them (jQuery,
jQuery UI, AngularJS, lodash, moment, Bootstrap and about 70 more) by their
content or file name, with the patterns of [Retire.js](https://github.com/RetireJS/retire.js),
and reads the Cordova plugins and their exact versions from
`assets/www/cordova_plugins.js`.

In Cordova apps it also checks the allow list and preferences in
`config.xml` (found through `resources.arsc` when resource paths are
obfuscated):

| Rule | Finding |
|---|---|
| `JRS-CORDOVA-001` | WebView can navigate to any site (`<allow-navigation>` matching every host), giving any page access to the Cordova plugins |
| `JRS-CORDOVA-002` | Network requests allowed to any origin (`<access origin="*">`, part of the default template, so LOW) |
| `JRS-CORDOVA-003` | Any URL can be opened in other apps (`<allow-intent href="*">`) |
| `JRS-CORDOVA-004` | Pages served from `file://` (`AndroidInsecureFileModeEnabled`) |
| `JRS-CORDOVA-005` | WebView can navigate to a cleartext `http://` site |

### Frameworks

Every report lists the cross-platform frameworks and engines found in the
app: Flutter, React Native, Capacitor, Cordova, .NET (Xamarin / MAUI), Unity,
NativeScript, Qt or Godot. They are recognized from files the framework ships
in every APK (e.g. `libflutter.so`, `assets/index.android.bundle`). A
framework may be what the app is built with or come with an embedded SDK:
for example, the Jitsi Meet SDK brings React Native into native apps. They are
shown in the table header, in the JSON and SARIF `target`, and as a
`jarsight:android:framework` property in CycloneDX.

### Vulnerabilities

Known vulnerabilities of Maven libraries and Cordova plugins (npm packages),
from OSV.dev, with aliases (CVE IDs), CVSS score, CWE and the versions that
fix them. Vulnerabilities of JavaScript libraries come from the Retire.js
data built into Jarsight, so they are reported offline too.

### Secrets

Formats with a recognizable prefix, to keep false positives low: AWS access
key IDs, Google API keys and OAuth client secrets, Stripe live keys, GitHub
tokens, Slack tokens and webhooks, SendGrid, OpenAI and Anthropic API keys,
PEM private keys and Firebase Realtime Database URLs. Jarsight looks in DEX
strings, manifest values, string resources, `assets/`, `res/raw/` and native
libraries.

88 more token formats come from [gitleaks](https://github.com/gitleaks/gitleaks)
(GitLab, DigitalOcean, Shopify, Hugging Face, Grafana, npm, PyPI...), with
rule IDs `JRS-SECRET-GL-<gitleaks rule>`. Only gitleaks rules whose secret
starts with a fixed prefix are imported: the rest look for a keyword next to
the value (`mailgun_key = ...`), and in compiled code the name and the value
are separate strings, so they would mostly give false positives.

Credentials are `CRITICAL`: anyone who downloads the app can extract them,
and they give access to code, data, servers or payments. Keys meant to ship
in apps (Google API keys, Firebase URLs, public keys) and test keys are
`LOW`, and Slack incoming webhooks, which can only post to one channel,
`MEDIUM`. If you know a token is harmless (revoked, or with no permissions),
leave it out with `--ignore-rule`.

Reports never show a full secret: at most half of it is displayed, with a
short SHA-256 fingerprint to recognize the same secret across reports.
Jarsight does not test whether a key is valid.

### Trackers

Tracking SDKs are detected from the classes defined in the app's DEX files,
using the code signatures of the [Exodus Privacy](https://exodus-privacy.eu.org)
tracker database. When [tweasel](https://tweasel.org) has documented what a
tracker transmits (advertising ID, device model, location...), the finding
lists it. The presence of an SDK does not prove that it runs or what it
sends.

## Limitations

Jarsight is a static analyzer. In particular:

- Obfuscated or relocated code (e.g. a tracker SDK renamed by R8) is not
  recognized without the build's mapping file, which only the developer has
  (app bundles include it). Many libraries (jsoup, Glide, RxJava, Guava,
  recent Firebase SDKs...) carry no version string at all, so they are
  listed without a version or not at all.
  In tests with open source apps, Jarsight found about two thirds of the
  libraries they declare. An empty result is not proof of absence.
- Only the DEX files Android loads (`classes*.dex`) are analyzed; code
  loaded at runtime from assets or the network is not.
- Native libraries are inventoried but not looked up in OSV; their CPE lets
  SBOM tools match them against the NVD.
- iOS apps (IPA) are not supported yet.
- In app bundles, only the bundle itself is analyzed: the APKs Google Play
  generates from it (and signs with its own key) may differ slightly.

## Responsible use

- Analyze only apps you are entitled to analyze, and respect the terms of the
  stores you obtain them from. Do not use Jarsight to bulk-download apps from
  Google Play, which its terms forbid.
- Findings are indicators that need human verification, not proof of a
  vulnerability or of a privacy violation.
- If you find a problem in someone else's app, report it privately to its
  developer and give them reasonable time to fix it before publishing
  anything. Prefer publishing aggregated statistics over naming individual
  apps.
- Reports can contain partial secrets and internal details of the analyzed
  app: share them with care.
- Nothing in Jarsight or its documentation is legal advice, including about
  regulations such as the EU Cyber Resilience Act.

## Data sources and attribution

| Data | Source | License |
|---|---|---|
| Tracker code signatures ([`data/exodus-trackers.json`](data/exodus-trackers.json)) | [Exodus Privacy](https://reports.exodus-privacy.eu.org) tracker database (ETIP) | [ODbL 1.0](https://opendatacommons.org/licenses/odbl/1-0/) / [DbCL 1.0](https://opendatacommons.org/licenses/dbcl/1-0/) |
| Data transmitted by trackers ([`data/tweasel-trackers.json`](data/tweasel-trackers.json)) | [tweasel TrackHAR](https://github.com/tweaselORG/TrackHAR) | CC0 1.0 |
| JavaScript library patterns and their vulnerabilities ([`data/retire-jslibs.json`](data/retire-jslibs.json)) | [Retire.js](https://github.com/RetireJS/retire.js), Copyright 2018 Erlend Oftedal | [Apache-2.0](data/LICENSE-retirejs.md) |
| Secret patterns imported from gitleaks ([`data/secrets-gitleaks.json`](data/secrets-gitleaks.json)) | [gitleaks](https://github.com/gitleaks/gitleaks), Copyright (c) 2019 Zachary Rice | [MIT](data/LICENSE-gitleaks.md) |
| OWASP MASVS, MASWE and MASTG identifiers on findings and rules (IDs and links only; no text is copied) | [OWASP Mobile Application Security](https://mas.owasp.org) | The MAS documents are [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| Vulnerabilities (queried at scan time, not bundled) | [OSV.dev](https://osv.dev), mostly from the [GitHub Advisory Database](https://github.com/github/advisory-database) | CC-BY 4.0 for the GitHub Advisory Database; other sources under their own terms |

Tracker signatures from the Exodus Privacy tracker database
(https://reports.exodus-privacy.eu.org), made available under the Open
Database License. `data/exodus-trackers.json` and any modified version of it
are distributed under the ODbL; see
[`data/LICENSE-exodus-trackers.md`](data/LICENSE-exodus-trackers.md). Reports
produced by Jarsight reproduce these credits.

The bundled tracker data is refreshed before each release with
`go run ./tools/update-trackers`, the JavaScript library data with
`go run ./tools/update-jslibs`, and the gitleaks patterns with
`go run ./tools/update-secrets`; Jarsight never queries the Exodus API,
Retire.js or gitleaks while scanning.

## Roadmap

Planned checks and integrations (the libraries of
Flutter and React Native apps, IPA files, DefectDojo...) are listed in
[ROADMAP.md](ROADMAP.md).

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md): in
short, sign off your commits (DCO), run `make check`, and never add real
third-party APKs to the repository. Everyone taking part is expected to
follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

To report a vulnerability in Jarsight itself, see [SECURITY.md](SECURITY.md).
Please do not open a public issue.

## License

Jarsight is licensed under the [Apache License 2.0](LICENSE). See
[NOTICE](NOTICE) for bundled data, and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the licenses of the Go
modules included in the binary. The tracker database in
`data/exodus-trackers.json` is licensed separately under the ODbL, as
described above.

Android is a trademark of Google LLC. Jarsight is an independent project and
is not affiliated with or endorsed by Google, GitHub, OWASP, Exodus Privacy,
tweasel or any other organization mentioned here.
