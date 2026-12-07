# Roadmap

What we plan to add to Jarsight, roughly in priority order. Plans change:
nothing here is a promise or has a date. If you want to work on one of these
items, open an issue first so we can agree on the approach (see
[CONTRIBUTING.md](CONTRIBUTING.md)).

Every item follows the project's rules: static analysis only, no network
access with `--offline`, code only under permissive licenses (MIT, BSD,
Apache-2.0, ISC, CC0), and data under open licenses that allow any use,
commercial included (also ODbL for the Exodus Privacy trackers and CC BY 4.0
for OSV.dev advisories), credited in [NOTICE](NOTICE).

## Done

- Manifest checks, library inventory (META-INF, properties, DEX and native
  strings), OSV.dev lookup, secrets, trackers (Exodus Privacy and tweasel).
- Table, JSON, SARIF 2.1.0 and CycloneDX 1.6 output.
- Hybrid apps: JavaScript libraries recognized with Retire.js and their
  vulnerabilities, Cordova plugins looked up in OSV.dev as npm packages.
- GitHub Action ([`jarsight/action`](https://github.com/jarsight/action)):
  code scanning upload, CycloneDX SBOM and a fail-on threshold.
- Cordova `config.xml` checks (allow list, insecure file mode) and the
  frameworks found in the app (Flutter, React Native, Cordova, .NET, Unity...)
  in every report.
- APK signature: schemes and signer certificates in every report; debug
  certificate, v1-only (Janus), weak key, weak digest and expired certificate
  checks.
- Split APKs and `.apks` / `.xapk` / `.apkm` bundles.
- Android App Bundles (`.aab`), including the dependency list and R8 mapping
  they carry for Google Play.
- R8/ProGuard mapping files (`--mapping`), checked against the app's build.
- Libraries without a version string, recognized by their packages.
- More manifest checks (test builds, task hijacking, scoped storage, unverified
  web links) and the requested permissions.
- Native library hardening (checksec): executable stack, W^X, text
  relocations, RELRO and stack canaries.
- Cleartext URLs that the app's network security policy allows.
- 88 more secret formats, imported from gitleaks.
- OWASP MASVS, MASWE and MASTG identifiers on every finding, for audits.
- Offline vulnerability database (`jarsight db update`, `--offline`) and a
  configuration file (`.jarsight.yaml`) with reviewed findings that expire.

## Next

### Standards

Checks contributed back to the OWASP MASTG, for tests Jarsight already
automates or could.

## Later

### More frameworks

As with Cordova, detect the technology and inventory its packages:

- Flutter (Dart packages, in the `pub` ecosystem of OSV.dev);
- React Native (npm packages in the JavaScript bundle);
- Capacitor (npm plugins);
- Xamarin / .NET MAUI (NuGet assemblies, in OSV.dev).

### Unity

Detect the Unity engine version of games, and report versions affected by
CVE-2025-59489.

### Integrations

- A "Jarsight Scan" importer for DefectDojo (until then, import the SARIF
  report).
- fastlane plugin, Bitrise step and GitLab CI template.
- Packages for Homebrew, Kali Linux and BlackArch.

### More input formats

iOS apps (IPA). APKs, split APKs, `.apks` / `.xapk` / `.apkm` bundles and
Android App Bundles (AAB) are already supported.

## Not planned

### Dynamic analysis

Jarsight stays a static analyzer: there will be no `jarsight lab`. To run
an app and see what it does, use existing free, open source tools:
[MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) for
dynamic analysis during an audit (MobSF for the audit, Jarsight in the
pipeline), and [tweasel](https://tweasel.org) to capture an app's traffic and
identify the personal data it sends. Jarsight does not include or link to
their code; the aim is to make its static inventory useful next to them, for
example so that traffic can be traced to the SDK and version that sent it.
