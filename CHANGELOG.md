# Changelog

All notable changes to Jarsight are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/) (before 1.0, minor
versions may contain breaking changes).

## [Unreleased]

## [0.1.0-alpha.5] - 2026-12-08

Fifth alpha: OWASP MASVS, MASWE and MASTG IDs on every finding, an
offline vulnerability database for scans without network access, and a
configuration file. Rule IDs and the JSON format may still change.

### Added

- Offline vulnerability database: `jarsight db update` downloads the OSV.dev
  data for Maven (and npm with `--ecosystem Maven,npm`) into the user cache
  directory, and `jarsight scan --offline` looks up vulnerabilities in it
  with no network access, with the same results as the online lookup.
  Versions are compared with OSV's own library (osv-scalibr). Scans warn
  when the database is more than a week old; `jarsight db status` shows its
  age. `--db-dir` chooses another directory, for CI caches.
- Configuration file: `.jarsight.yaml` in the current directory, or
  `--config`, holds the options of `jarsight scan`; flags take precedence.
  Ignored findings can carry a reason and an expiry date, after which they
  are reported again with a warning.
- OWASP Mobile Application Security IDs on every finding: the MASVS
  controls it fails, the MASWE weaknesses it is an instance of and, where
  one matches, the MASTG test the rule automates. They appear in JSON
  (`mas`), as SARIF tags (`external/owasp-mas/masvs-network-1`), in the
  table and in the rules documentation, with links to mas.owasp.org.
  Vulnerabilities in libraries map to MASVS-CODE-3 and MASWE-0044.

### Changed

- `--offline` scans used to skip the vulnerability lookup; they now use the
  offline database when there is one.
- JRS-MANIFEST-008 (task hijacking) explains when it is exploitable: it
  needs malware on the device, Android 10 or older and a user who falls for
  a fake screen. It stays LOW.
- New dependencies: `github.com/google/osv-scalibr` (Apache-2.0, only its
  version comparison package is linked) and `go.yaml.in/yaml/v3` (MIT and
  Apache-2.0); `github.com/spf13/pflag` 1.0.9 → 1.0.10. Their licenses are in
  `THIRD_PARTY_NOTICES.md` and `NOTICE`.

## [0.1.0-alpha.4] - 2026-12-06

Fourth alpha: Android App Bundles (`.aab`), R8 mapping files for
obfuscated apps, and reports that no longer change between runs. Rule IDs
and the JSON format may still change.

### Added

- Android App Bundles (`.aab`): the base module and any feature or asset
  pack modules are scanned with the same checks as an APK, with paths in the
  bundle in the report (`base/dex/classes.dex`). The upload key's
  certificate is shown; the APK signature checks do not apply, since Google
  Play re-signs the APKs it delivers. The Maven dependencies the bundle
  declares for Google Play are listed with exact versions (evidence method
  `bundle-dependencies`).
- `--mapping`: the build's R8/ProGuard mapping file, to recognize renamed
  classes in obfuscated apps (libraries recognized by their packages, and
  trackers). The mapping must have the R8 map ID recorded in the app's code;
  one of another build is refused. App bundles carry their own mapping,
  used automatically.
- Reports say what was scanned (`target.format`: `apk` or `aab`), the other
  modules of a bundle (`target.modules`) and the mapping used
  (`target.mapping`). CycloneDX adds `jarsight:android:packageFormat`,
  `mappingId` and `mappingVerified` properties.

### Fixed

- Reports are identical from one run to the next. When the same secret was
  in several resources, the one reported could change between runs (resource
  strings were read in random order), which made SARIF uploads and report
  diffs noisy.
- `THIRD_PARTY_NOTICES.md` includes the license of Go itself, whose runtime
  and standard library are in every binary, and the container image ships
  the license of every bundled data file (the gitleaks one was missing).

## [0.1.0-alpha.3] - 2026-12-06

Third alpha: binaries built with Go 1.27.4, documentation for every rule
linked from the reports, native library hardening checks, more manifest
checks and 88 secret formats from gitleaks. Rule IDs and the JSON format
may still change.

### Security

- Builds require Go 1.27.4. The 0.1.0-alpha.1 and 0.1.0-alpha.2 binaries
  were built with Go 1.27.0, whose standard library has known
  vulnerabilities fixed in later patch releases, mostly in the HTTP/2, TLS
  and certificate code used for the OSV.dev lookup (GO-2026-6603 to
  GO-2026-6613, GO-2026-6809, GO-2026-6859). govulncheck in CI found them.
- Bundles (`.apks`, `.xapk`, `.apkm`) no longer hold their APKs in memory:
  they are extracted to a private temporary directory, removed after the
  scan. In 0.1.0-alpha.2, a small, highly compressed bundle could make
  Jarsight use several gigabytes of memory (a 1.2 MB file took 3.4 GB; now
  17 MB).

### Added

- Manifest checks: test builds (`JRS-MANIFEST-007`), task hijacking
  (StrandHogg, `JRS-MANIFEST-008`), opting out of scoped storage
  (`JRS-MANIFEST-009`) and web links without App Links verification
  (`JRS-MANIFEST-010`).
- 88 more secret formats, imported from gitleaks v8.30.1 (MIT) into
  `data/secrets-gitleaks.json` by `tools/update-secrets`: only rules whose
  secret starts with a fixed prefix, without duplicates of Jarsight's own
  rules (`JRS-SECRET-GL-*`). Rules can require a minimum entropy. The
  anchors of all rules are found in one pass over each string, and in large
  strings patterns only run next to them, so the secret scan is faster than
  before despite the extra rules.
- Cleartext URLs (`JRS-NETWORK-001`): hosts of `http://` URLs in the app's
  code that its network security policy lets it reach without encryption.
  Namespaces, schemas, specifications, licenses, documentation and app store
  links, and URLs in JavaScript comments (license headers, credits) are left
  out.
- Native libraries are checked for exploit mitigations, as checksec does:
  executable stack (`JRS-NATIVE-001`), writable and executable segments
  (`JRS-NATIVE-002`), text relocations (`JRS-NATIVE-003`), RELRO
  (`JRS-NATIVE-004`) and stack canaries (`JRS-NATIVE-005`). The libraries
  are decompressed once, for the inventory and these checks.
- Reports list the permissions the app requests (`target.permissions`),
  marking the dangerous and special-access ones; the table shows them.
- Documentation at <https://jarsight.dev/docs/>: usage, output formats,
  severity criteria and every rule with what it detects, why it matters and
  how to fix it. It is generated from the code (`tools/gen-docs`), and each
  finding links to its rule: `help` in JSON, `helpUri` in SARIF and a
  "How to fix" line in the table.
- govulncheck runs in CI, every week and before each release
  (`make vulncheck`).
- Fuzz tests for the signature parsers (PKCS#7, X.509, v2/v3 blocks, APK
  Signing Block) and the package matcher.

### Changed

- Embedded credentials are `CRITICAL` (AWS, GitHub, Slack, SendGrid, OpenAI,
  Anthropic, Google OAuth client secrets, Stripe restricted keys and private
  keys were `HIGH`): anyone who downloads the app can extract and use them.
  Keys meant for client apps and test keys stay `LOW`. Use `--ignore-rule`
  for tokens known to be harmless.

## [0.1.0-alpha.2] - 2026-12-06

Second alpha: whole apps from devices and stores (base APK and splits),
signature checks, a much larger SBOM, and a GitHub Action. Rule IDs and the
JSON format may still change.

### Added

- Scan a base APK together with its split APKs
  (`jarsight scan base.apk split_config.arm64_v8a.apk ...`), or a bundle file
  holding them (`.apks` from bundletool, `.xapk`, `.apkm`). Results are
  merged; paths from splits start with the split's name (`target.splits`).
- APK signatures (v1, v2, v3, v3.1) are read and reported: schemes and each
  signer's certificate, with its SHA-256 fingerprint (`target.signing`), and
  checked for a debug certificate (`JRS-SIGN-001`), v1-only signing
  (`JRS-SIGN-002`, Janus), weak keys (`JRS-SIGN-003`), weak v1 digests
  (`JRS-SIGN-004`) and expired certificates (`JRS-SIGN-005`). Unsigned APKs
  get a warning.
- Libraries without a version string are recognized by the packages of
  their classes (50 libraries, such as Glide, Gson, jsoup, Guava, RxJava and
  Retrofit; `data/library-packages.json`) and listed without a version. On
  47 F-Droid apps this adds 236 components.
- Reports list the cross-platform frameworks and engines found in the app
  (Flutter, React Native, Capacitor, Cordova, .NET, Unity, NativeScript, Qt,
  Godot), whether the app is built with them or an embedded SDK brings them:
  `target.frameworks` in JSON and SARIF, a `jarsight:android:framework`
  property in CycloneDX.
- Cordova `config.xml` checks: navigation to any site (`JRS-CORDOVA-001`),
  any network origin (`JRS-CORDOVA-002`), any intent URL (`JRS-CORDOVA-003`),
  `file://` mode (`JRS-CORDOVA-004`) and cleartext navigation
  (`JRS-CORDOVA-005`).
- GitHub Action: [`jarsight/action@v1`](https://github.com/jarsight/action)
  scans an APK in a workflow, uploads the SARIF report to code scanning and
  can fail the build on a severity threshold.
- `go run ./tools/demo-apk` writes a small synthetic app with known problems,
  for demos and integration tests.

### Changed

- `jarsight scan` accepts several files (a base APK and its splits).
- New finding categories: `configuration` (Cordova) and `signing`.

## [0.1.0-alpha.1] - 2026-12-06

First public pre-release. This is an **alpha**: expect false positives and
missed libraries, and rule IDs and the JSON format may still change. Please
[report what it gets wrong](https://github.com/jarsight/jarsight/issues/new/choose).
Binaries for Linux, macOS and Windows (amd64 and arm64) come with SHA-256
checksums and build provenance attestations
(`gh attestation verify <file> --repo jarsight/jarsight`).

### Added

- `jarsight scan` for Android APKs, with table, JSON, SARIF 2.1.0 and
  CycloneDX 1.6 output, `--severity` threshold, `--exit-code` and
  `--offline`. The table lists findings and counts components and warnings;
  `--list-components` and `--show-warnings` list them too, and
  `--ignore-rule` leaves out findings already reviewed and accepted.
- Hardened APK reader: limits against ZIP bombs, tolerance of tampered
  archives (unknown compression methods, duplicate entries), and warnings
  that reveal anti-analysis tricks.
- Own parsers for binary XML, `resources.arsc` and DEX files.
- Manifest checks `JRS-MANIFEST-001` to `006`, following Android's defaults
  for the app's SDK levels and its network security configuration.
- Library inventory from `META-INF` and `.properties` files and version
  strings in DEX code and native libraries, with PURL, CPE and evidence.
- Known vulnerabilities from OSV.dev, with an on-disk cache.
- Detection of hard-coded secrets, redacted and fingerprinted in reports.
- Detection of tracking SDKs with the Exodus Privacy signatures, enriched
  with tweasel data on what they transmit.
- Hybrid apps: JavaScript libraries recognized with the Retire.js patterns,
  with their known vulnerabilities (offline too), and Cordova plugins
  checked in OSV.dev as npm packages.
- Sanitization of all text taken from scanned apps before it reaches the
  terminal.

[Unreleased]: https://github.com/jarsight/jarsight/compare/v0.1.0-alpha.5...HEAD
[0.1.0-alpha.5]: https://github.com/jarsight/jarsight/compare/v0.1.0-alpha.4...v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/jarsight/jarsight/compare/v0.1.0-alpha.3...v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/jarsight/jarsight/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/jarsight/jarsight/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/jarsight/jarsight/releases/tag/v0.1.0-alpha.1
