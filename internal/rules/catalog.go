package rules

import "github.com/jarsight/jarsight/internal/finding"

const (
	low    = finding.SeverityLow
	medium = finding.SeverityMedium
	high   = finding.SeverityHigh

	android = "https://developer.android.com/"
	// bionicChanges lists what the dynamic linker refuses to load, by API level.
	bionicChanges = "https://android.googlesource.com/platform/bionic/+/main/android-changes-for-ndk-developers.md"
)

func always(s finding.Severity) []Level { return []Level{{Severity: s}} }

var builtin = []Section{
	{
		ID: "manifest", Title: "Manifest",
		Intro: "Checks of `AndroidManifest.xml` and the network security configuration it points to.",
		Rules: []Rule{
			{
				ID: "JRS-MANIFEST-001", Category: finding.CategoryManifest, Title: "Application is debuggable",
				MAS:     mas("MASVS-RESILIENCE-4", "MASWE-0063", "MASTG-TEST-0226"),
				Levels:  always(high),
				Detects: "`android:debuggable=\"true\"` on the `<application>` element.",
				Risk: "Anyone with physical or ADB access to a device can attach a debugger to the app, read and change its " +
					"memory, and run commands with its permissions (`run-as`), including reading its private files. " +
					"Release builds should never be debuggable.",
				Fix: "Remove `android:debuggable` from the manifest and let the build system set it: Gradle makes debug " +
					"builds debuggable and release builds not. Check that `debuggable` is not set to `true` in the " +
					"`release` build type.",
				References: []string{android + "guide/topics/manifest/application-element#debug"},
				CWE:        []string{"CWE-489"},
			},
			{
				ID: "JRS-MANIFEST-002", Category: finding.CategoryManifest, Title: "Application data can be backed up",
				MAS: mas("MASVS-STORAGE-2", "MASWE-0006", "MASTG-TEST-0262"),
				Levels: []Level{
					{medium, "`android:allowBackup=\"true\"` is set explicitly, without backup rules"},
					{low, "`android:allowBackup` is not set (it defaults to `true`), or backup rules are defined"},
				},
				Detects: "Apps whose data is included in Android backups and device-to-device transfers.",
				Risk: "Files, databases and shared preferences of the app end up in backups, where they can be extracted " +
					"(for example with `adb backup` on older Android versions) or restored onto another device, " +
					"together with tokens and session data.",
				Fix: "Set `android:allowBackup=\"false\"` if the app does not need backups. Otherwise, define which files " +
					"are backed up with `android:dataExtractionRules` (Android 12+) and `android:fullBackupContent`, " +
					"and leave out tokens, keys and personal data.",
				References: []string{android + "guide/topics/data/autobackup", android + "guide/topics/manifest/application-element#allowbackup"},
				CWE:        []string{"CWE-530"},
			},
			{
				ID: "JRS-MANIFEST-003", Category: finding.CategoryManifest, Title: "Cleartext traffic permitted",
				MAS: mas("MASVS-NETWORK-1", "MASWE-0026", "MASTG-TEST-0235"),
				Levels: []Level{
					{medium, "cleartext traffic is enabled explicitly for all domains (`android:usesCleartextTraffic=\"true\"` or `cleartextTrafficPermitted=\"true\"` in `base-config`)"},
					{low, "it is enabled by default (`targetSdkVersion` below 28), or only for some domains"},
				},
				Detects: "Apps whose network security policy lets them use unencrypted HTTP.",
				Risk: "HTTP traffic can be read and modified by anyone on the network path: public Wi-Fi, a compromised " +
					"router, a malicious VPN. Pages and data loaded over HTTP can be replaced.",
				Fix: "Use HTTPS for every connection and block cleartext traffic: set `android:usesCleartextTraffic=\"false\"`, " +
					"or `cleartextTrafficPermitted=\"false\"` in the `base-config` of the network security configuration. " +
					"If a server cannot use HTTPS, allow cleartext only for its domain in a `domain-config`.",
				References: []string{android + "privacy-and-security/security-config#CleartextTrafficPermitted", android + "privacy-and-security/risks/cleartext-communications"},
				CWE:        []string{"CWE-319"},
			},
			{
				ID: "JRS-MANIFEST-004", Category: finding.CategoryManifest, Title: "Exported component not protected by a permission",
				MAS: mas("MASVS-PLATFORM-1", "MASWE-0018", "MASTG-TEST-0364 MASTG-TEST-0365 MASTG-TEST-0366"),
				Levels: []Level{
					{medium, "a service, broadcast receiver or content provider"},
					{low, "an activity"},
				},
				Detects: "Activities, services, receivers and providers that other apps can start or query " +
					"(`android:exported=\"true\"`, or exported implicitly by an intent filter on old target SDKs) and that " +
					"are not protected by a permission, or only by a `normal` or `dangerous` one, which any app can obtain. " +
					"The launcher activity is not reported.",
				Risk: "Any app on the device can call the component with data it chooses. Depending on what the component " +
					"does, that can leak data, trigger actions on the user's behalf or reach code that was meant to be " +
					"internal. Services, receivers and providers usually do more with their input than activities.",
				Fix: "Set `android:exported=\"false\"` on components that only the app itself uses. For components that " +
					"other apps must reach, require a permission (`android:permission`, with `protectionLevel=\"signature\"` " +
					"for your own apps) and validate every input.",
				References: []string{android + "privacy-and-security/risks/android-exported", android + "guide/topics/manifest/activity-element#exported"},
				CWE:        []string{"CWE-926"},
			},
			{
				ID: "JRS-MANIFEST-005", Category: finding.CategoryManifest, Title: "Supports Android versions older than 7.0",
				MAS:     mas("MASVS-CODE-1 MASVS-NETWORK-1", "MASWE-0041 MASWE-0027", "MASTG-TEST-0285"),
				Levels:  always(low),
				Detects: "`minSdkVersion` below 24.",
				Risk: "The app can be installed on Android versions that no longer receive security updates, and that " +
					"trust user-installed certificates by default and lack other platform protections.",
				Fix: "Raise `minSdkVersion` when your users allow it. If old versions must stay supported, keep in mind " +
					"that the platform protects the app less there.",
				References: []string{android + "guide/topics/manifest/uses-sdk-element"},
			},
			{
				ID: "JRS-MANIFEST-006", Category: finding.CategoryManifest, Title: "User-installed CAs trusted",
				MAS: mas("MASVS-NETWORK-1", "MASWE-0027", "MASTG-TEST-0286"),
				Levels: []Level{
					{high, "the `base-config` of the network security configuration trusts user certificates for every connection"},
					{medium, "user certificates are trusted by default (`targetSdkVersion` below 24), only for some domains, or by `debug-overrides` in a debuggable build"},
				},
				Detects: "Apps that accept HTTPS certificates issued by certificate authorities the user (or someone with " +
					"access to the device) installed.",
				Risk: "Whoever installs a certificate authority on the device, such as malware, a company profile or an " +
					"attacker with brief access, can intercept and change the app's HTTPS traffic.",
				Fix: "Trust only system certificate authorities: remove `<certificates src=\"user\"/>` from the network " +
					"security configuration, and target API 24 or later. To test with an intercepting proxy, trust user " +
					"certificates only in `debug-overrides`, which apply to debuggable builds.",
				References: []string{android + "privacy-and-security/security-config#TrustingAdditionalCas"},
				CWE:        []string{"CWE-295"},
			},
			{
				ID: "JRS-MANIFEST-007", Category: finding.CategoryManifest, Title: "Application is a test build",
				MAS:     mas("MASVS-RESILIENCE-3", "MASWE-0061", ""),
				Levels:  always(low),
				Detects: "`android:testOnly=\"true\"` on the `<application>` element.",
				Risk: "Android Studio sets it on builds launched from the IDE. A test build is rarely meant to be " +
					"distributed, and may include debug code or settings.",
				Fix: "Distribute builds made with `./gradlew assembleRelease` (or `bundleRelease`), not the APK Android " +
					"Studio installs when you run the app.",
				References: []string{android + "guide/topics/manifest/application-element#testOnly"},
				CWE:        []string{"CWE-489"},
			},
			{
				ID: "JRS-MANIFEST-008", Category: finding.CategoryManifest, Title: "Activities open to task hijacking (StrandHogg)",
				MAS:    mas("MASVS-CODE-1", "MASWE-0041", ""),
				Levels: always(low),
				Detects: "Apps that run on Android 10 or older (`minSdkVersion` below 30) with activities that use " +
					"`launchMode=\"singleTask\"` or `allowTaskReparenting=\"true\"` and the default task affinity (the " +
					"package name) or another non-empty one.",
				Risk: "A malicious app installed on the same device can declare the same task affinity and place its own " +
					"activity in the app's task. When the user opens the app, they see the attacker's screen, for example " +
					"a fake login page, instead of the real one.\n\n" +
					"Disclaimer: this is a hardening issue, reported as LOW, not a remotely exploitable flaw. An attack " +
					"needs all three: a malicious app already installed on the same device, Android 10 or older (Android " +
					"11 fixed it in the platform), and a user who falls for the fake screen. Google's guidance names " +
					"`allowTaskReparenting` and task affinities; `singleTask` activities are included because the " +
					"published StrandHogg research showed them to be exploitable too. Many apps use `singleTask` on their " +
					"main activity, so expect this finding often: if the app only supports recent Android versions or you " +
					"accept the risk, leave it out with `--ignore-rule JRS-MANIFEST-008`.",
				Fix: "Set `android:taskAffinity=\"\"` on the reported activities, or on the `<application>` element for all " +
					"of them, unless the app relies on task affinities. Avoid `allowTaskReparenting=\"true\"`.",
				References: []string{android + "privacy-and-security/risks/strandhogg", android + "guide/topics/manifest/activity-element#aff"},
				CWE:        []string{"CWE-1021"},
			},
			{
				ID: "JRS-MANIFEST-009", Category: finding.CategoryManifest, Title: "Opts out of scoped storage",
				MAS:     mas("MASVS-STORAGE-2", "MASWE-0002", ""),
				Levels:  always(low),
				Detects: "`android:requestLegacyExternalStorage=\"true\"` with `targetSdkVersion` 29.",
				Risk: "On Android 10, the app keeps the old model of shared storage, where files it writes to external " +
					"storage can be read by other apps with storage permission.",
				Fix: "Migrate to scoped storage (app-specific directories, MediaStore, the Storage Access Framework) and " +
					"remove `requestLegacyExternalStorage`. Targeting API 30 or later ignores it.",
				References: []string{android + "training/data-storage/use-cases#opt-out-in-production-app"},
				CWE:        []string{"CWE-276"},
			},
			{
				ID: "JRS-MANIFEST-010", Category: finding.CategoryManifest, Title: "Web links not verified",
				MAS:    mas("MASVS-PLATFORM-1", "MASWE-0029", "MASTG-TEST-0393"),
				Levels: always(low),
				Detects: "Intent filters that open `http` and `https` links for named domains without " +
					"`android:autoVerify=\"true\"`, in apps that run on Android 11 or older.",
				Risk: "Without App Links verification, any app can register the same links. On older Android versions the " +
					"user is asked which app opens them, and a malicious app can receive links meant for this one, with " +
					"the tokens they may carry (password resets, OAuth redirects). If the links belong to other sites, " +
					"this is expected.",
				Fix: "Add `android:autoVerify=\"true\"` to the intent filter and publish `/.well-known/assetlinks.json` on " +
					"each domain. Never send secrets in links that an unverified filter receives.",
				References: []string{android + "training/app-links/verify-android-applinks"},
				CWE:        []string{"CWE-939"},
			},
		},
	},
	{
		ID: "signing", Title: "Signing",
		Intro: "Checks of the APK signature and the signing certificates.",
		Rules: []Rule{
			{
				ID: "JRS-SIGN-001", Category: finding.CategorySigning, Title: "APK signed with the Android debug certificate",
				MAS:     mas("MASVS-RESILIENCE-2", "MASWE-0056", ""),
				Levels:  always(medium),
				Detects: "APKs signed with the debug certificate Android Studio generates (`CN=Android Debug`).",
				Risk: "The app is a debug build, not the one meant for users, and the debug key is not protected like a " +
					"release key: updates signed with it cannot be trusted.",
				Fix:        "Sign releases with your release key, or with Play App Signing, never with `debug.keystore`.",
				References: []string{"https://developer.android.com/studio/publish/app-signing"},
			},
			{
				ID: "JRS-SIGN-002", Category: finding.CategorySigning, Title: "APK signed only with the v1 (JAR) scheme",
				MAS:     mas("MASVS-RESILIENCE-2", "MASWE-0056", "MASTG-TEST-0224"),
				Levels:  always(medium),
				Detects: "APKs with a v1 (JAR) signature and no v2, v3 or v4 signature.",
				Risk: "Android 5.0 to 8.0 without the December 2017 patch accept APKs with extra data that the v1 " +
					"signature does not cover (Janus, CVE-2017-13156), so an attacker can inject code into a signed APK.",
				Fix: "Sign with the v2 scheme or later: `apksigner` and the Android Gradle plugin do it by default unless " +
					"`v2SigningEnabled false` is set.",
				References: []string{"https://source.android.com/docs/security/features/apksigning", "https://nvd.nist.gov/vuln/detail/CVE-2017-13156"},
				CWE:        []string{"CWE-347"},
			},
			{
				ID: "JRS-SIGN-003", Category: finding.CategorySigning, Title: "APK signed with a weak key",
				MAS: mas("MASVS-RESILIENCE-2", "MASWE-0056", "MASTG-TEST-0225"),
				Levels: []Level{
					{high, "an RSA or DSA key under 1024 bits, or an EC key under 224 bits"},
					{medium, "an RSA or DSA key of 1024 to 2047 bits"},
				},
				Detects: "Signing keys shorter than current recommendations.",
				Risk: "Whoever recovers the private key can sign updates that Android installs over the app, with access " +
					"to all its data. 1024-bit RSA is within reach of well-funded attackers; shorter keys, of anyone.",
				Fix: "Rotate to a key of at least 2048 bits (RSA) or 256 bits (EC) with APK Signature Scheme v3 key " +
					"rotation, or with Play App Signing.",
				References: []string{"https://source.android.com/docs/security/features/apksigning/v3"},
				CWE:        []string{"CWE-326"},
			},
			{
				ID: "JRS-SIGN-004", Category: finding.CategorySigning, Title: "v1 signature uses a weak digest",
				MAS: mas("MASVS-RESILIENCE-2", "MASWE-0056", ""),
				Levels: []Level{
					{medium, "MD5"},
					{low, "SHA-1"},
				},
				Detects: "v1-only signatures whose digests are MD5 or SHA-1.",
				Risk: "Collisions can be computed for MD5, and at a high cost for SHA-1, which would let an attacker " +
					"replace signed content on devices that only check the v1 signature.",
				Fix:        "Sign with the v2 scheme or later, whose digests are SHA-256 or stronger.",
				References: []string{"https://source.android.com/docs/security/features/apksigning"},
				CWE:        []string{"CWE-328"},
			},
			{
				ID: "JRS-SIGN-005", Category: finding.CategorySigning, Title: "Signing certificate has expired",
				MAS:     mas("MASVS-RESILIENCE-2", "MASWE-0056", ""),
				Levels:  always(low),
				Detects: "Signing certificates past their validity date.",
				Risk: "Android does not check certificate dates when it installs apps, but an expired certificate is a " +
					"sign of an old or unmaintained signing setup, and some stores and tools reject it.",
				Fix: "No action is needed for Android itself. For new apps, create keys valid for at least 25 years, as " +
					"Google Play requires.",
				References: []string{"https://developer.android.com/studio/publish/app-signing"},
			},
		},
	},
	{
		ID: "cordova", Title: "Cordova",
		Intro: "Checks of `config.xml` in Cordova apps, whose code runs in a WebView with access to native plugins.",
		Rules: []Rule{
			{
				ID: "JRS-CORDOVA-001", Category: finding.CategoryConfiguration, Title: "Cordova WebView can navigate to any site",
				MAS:     mas("MASVS-PLATFORM-2", "MASWE-0035", ""),
				Levels:  always(high),
				Detects: "An `<allow-navigation>` entry that matches every host (`*`, `http://*/*`, `https://*/*`).",
				Risk: "The WebView can load any site in the app's main frame, where pages have access to every Cordova " +
					"plugin: files, camera, contacts, whatever the app can do.",
				Fix: "List only the origins the app must navigate to in `<allow-navigation>`, and open other links in the " +
					"browser (`<allow-intent>`, or the InAppBrowser plugin, which has no plugin access).",
				References: []string{"https://cordova.apache.org/docs/en/latest/guide/appdev/allowlist/"},
				CWE:        []string{"CWE-749"},
			},
			{
				ID: "JRS-CORDOVA-002", Category: finding.CategoryConfiguration, Title: "Cordova app can reach any network origin",
				MAS:     mas("MASVS-PLATFORM-2", "", ""),
				Levels:  always(low),
				Detects: "`<access origin=\"*\">`, which the default Cordova template includes.",
				Risk: "The app's code can send requests to any server. Since cordova-android 4 it no longer controls " +
					"navigation, so the risk is limited, but it removes a layer of defense.",
				Fix:        "List the servers the app uses in `<access origin>`, and set a Content Security Policy in `index.html`.",
				References: []string{"https://cordova.apache.org/docs/en/latest/guide/appdev/allowlist/"},
				CWE:        []string{"CWE-942"},
			},
			{
				ID: "JRS-CORDOVA-003", Category: finding.CategoryConfiguration, Title: "Cordova app can open any URL in other apps",
				MAS:     mas("MASVS-PLATFORM-1", "", ""),
				Levels:  always(low),
				Detects: "`<allow-intent href=\"*\">`.",
				Risk: "Any link in the app's pages can launch other apps with arbitrary URLs and schemes, which injected " +
					"content can abuse.",
				Fix:        "Allow only the schemes the app needs, such as `https://*/*`, `tel:*` or `mailto:*`.",
				References: []string{"https://cordova.apache.org/docs/en/latest/guide/appdev/allowlist/"},
			},
			{
				ID: "JRS-CORDOVA-004", Category: finding.CategoryConfiguration, Title: "Cordova app loads its pages from file:// URLs",
				MAS:     mas("MASVS-PLATFORM-2", "MASWE-0034", "MASTG-TEST-0252"),
				Levels:  always(medium),
				Detects: "`<preference name=\"AndroidInsecureFileModeEnabled\" value=\"true\">`.",
				Risk: "Pages served from `file://` run with file access, so a script injected into the app can read local " +
					"files, as in Cordova apps before cordova-android 10.",
				Fix: "Remove the preference: the app is then served from `https://localhost`, with the same-origin rules " +
					"of a website.",
				References: []string{"https://cordova.apache.org/docs/en/latest/config_ref/"},
				CWE:        []string{"CWE-552"},
			},
			{
				ID: "JRS-CORDOVA-005", Category: finding.CategoryConfiguration, Title: "Cordova WebView can navigate to a cleartext site",
				MAS:     mas("MASVS-NETWORK-1 MASVS-PLATFORM-2", "MASWE-0026", ""),
				Levels:  always(medium),
				Detects: "An `<allow-navigation>` entry for an `http://` origin.",
				Risk: "Pages from that origin travel unencrypted and get access to the Cordova plugins, so anyone on the " +
					"network path can inject code with the app's native capabilities.",
				Fix:        "Use `https://` for every origin in `<allow-navigation>`.",
				References: []string{"https://cordova.apache.org/docs/en/latest/guide/appdev/allowlist/"},
				CWE:        []string{"CWE-319"},
			},
		},
	},
	{
		ID: "native", Title: "Native libraries",
		Intro: "Exploit mitigations of the native libraries (`lib/*/*.so`), as `checksec` reports them. Each rule " +
			"reports how many libraries lack the mitigation, once per app.",
		Rules: []Rule{
			{
				ID: "JRS-NATIVE-001", Category: finding.CategoryNative, Title: "Native libraries with an executable stack",
				MAS:     mas("MASVS-CODE-4", "MASWE-0045", ""),
				Levels:  always(medium),
				Detects: "Libraries whose `PT_GNU_STACK` program header marks the stack executable.",
				Risk:    "A memory corruption bug in the library becomes easier to exploit: code written to the stack can run.",
				Fix: "Rebuild with a current NDK, which marks the stack non-executable, and check that no assembly file " +
					"or linker flag (`-z execstack`) asks for an executable one.",
				References: []string{android + "ndk/guides/abis", "https://github.com/slimm609/checksec"},
				CWE:        []string{"CWE-119"},
			},
			{
				ID: "JRS-NATIVE-002", Category: finding.CategoryNative, Title: "Native libraries with writable and executable segments",
				MAS:     mas("MASVS-CODE-4", "MASWE-0045", ""),
				Levels:  always(medium),
				Detects: "Libraries with a loadable segment that is both writable and executable (W^X violation).",
				Risk: "An attacker who can write to memory can write code into that segment and run it, which the " +
					"separation of writable and executable memory normally prevents. Android refuses to load such " +
					"libraries for apps targeting API 26 or later.",
				Fix:        "Rebuild with a current NDK and remove linker scripts or flags that merge code and data segments.",
				References: []string{android + "ndk/guides/abis", bionicChanges, "https://github.com/slimm609/checksec"},
				CWE:        []string{"CWE-119"},
			},
			{
				ID: "JRS-NATIVE-003", Category: finding.CategoryNative, Title: "Native libraries with text relocations",
				MAS:     mas("MASVS-CODE-4", "MASWE-0045", ""),
				Levels:  always(medium),
				Detects: "Libraries with text relocations (`DT_TEXTREL`).",
				Risk: "The code segment has to be made writable while the library loads. Android refuses to load such " +
					"libraries for apps targeting API 23 or later.",
				Fix:        "Compile every object of the library as position-independent code (`-fPIC`), including assembly files.",
				References: []string{android + "ndk/guides/abis", bionicChanges, "https://github.com/slimm609/checksec"},
				CWE:        []string{"CWE-119"},
			},
			{
				ID: "JRS-NATIVE-004", Category: finding.CategoryNative, Title: "Native libraries without RELRO",
				MAS:     mas("MASVS-CODE-4", "MASWE-0045", ""),
				Levels:  always(low),
				Detects: "Libraries with relocations and no `PT_GNU_RELRO` segment.",
				Risk: "The tables of addresses the library uses to call functions stay writable after loading, so a memory " +
					"corruption bug can redirect a call to the attacker's code.",
				Fix:        "Rebuild with a current NDK, which links with `-z relro -z now` by default, and remove `-z norelro`.",
				References: []string{android + "ndk/guides/abis", "https://github.com/slimm609/checksec"},
				CWE:        []string{"CWE-119"},
			},
			{
				ID: "JRS-NATIVE-005", Category: finding.CategoryNative, Title: "Native libraries without stack canaries",
				MAS:    mas("MASVS-CODE-4", "MASWE-0045", "MASTG-TEST-0223"),
				Levels: always(low),
				Detects: "C and C++ libraries that use buffer functions (`strcpy`, `memcpy`, `sprintf`...) and do not " +
					"import `__stack_chk_fail`. Go, Rust and Dart libraries, and `libc++_shared.so`, are not reported.",
				Risk: "Stack buffer overflows are not detected before the function returns, which makes them easier to " +
					"exploit.",
				Fix: "Compile with `-fstack-protector-strong` (the NDK default) and check that no build script adds " +
					"`-fno-stack-protector`.",
				References: []string{android + "ndk/guides/abis", "https://github.com/slimm609/checksec"},
				CWE:        []string{"CWE-121"},
			},
		},
	},
	{
		ID: "network", Title: "Network",
		Intro: "Servers the app may reach, from the URLs in its code.",
		Rules: []Rule{
			{
				ID: "JRS-NETWORK-001", Category: finding.CategoryNetwork, Title: "Cleartext HTTP URLs",
				MAS:    mas("MASVS-NETWORK-1", "MASWE-0026", "MASTG-TEST-0233"),
				Levels: always(low),
				Detects: "Hosts of `http://` URLs in the app's code (DEX, the manifest, and the JavaScript and HTML of " +
					"hybrid apps) that its network security policy lets it reach without encryption. One finding per " +
					"app, listing the hosts. XML namespaces, schemas, licenses, documentation and store links, local " +
					"addresses and URLs in JavaScript comments are left out.",
				Risk: "Whatever the app sends to or loads from these URLs can be read and modified on the network. Some " +
					"URLs may be unused, for example in a library.",
				Fix: "Use `https://` for these URLs, and block cleartext traffic in the network security configuration " +
					"so that a forgotten `http://` URL fails instead of leaking data.",
				References: []string{android + "privacy-and-security/risks/cleartext-communications"},
				CWE:        []string{"CWE-319"},
			},
		},
	},
}

var trackerSection = Section{
	ID: "trackers", Title: "Trackers",
	Intro: "Tracking and analytics SDKs, recognized by the code signatures of the Exodus Privacy tracker database " +
		"(Open Database License), with the data each one sends according to tweasel (CC0).",
	Rules: []Rule{{
		ID: trackerPrefix, Category: finding.CategoryTracker, Title: "Tracker",
		MAS:    mas("MASVS-PRIVACY-3", "MASWE-0073", ""),
		Levels: always(low),
		Detects: "A tracking SDK in the app's code. The finding ID is `JRS-TRACKER-` followed by the tracker's " +
			"number in the Exodus Privacy database, whose page the finding links to.",
		Risk: "Trackers send data about the user and the device to third parties. That is a privacy issue rather " +
			"than a vulnerability, and it must match the app's privacy policy and its Data safety section on " +
			"Google Play.",
		Fix: "Check that every tracker is needed and declared, configure what it collects, and get consent where " +
			"the law requires it. Use `--ignore-rule JRS-TRACKER-<number>` for trackers you have reviewed.",
		References: []string{"https://reports.exodus-privacy.eu.org/en/trackers/"},
	}},
}

const (
	secretsIntro = "Credentials and other sensitive values in the app's code, resources, assets and native " +
		"libraries. Reports show at most half of a secret, with a SHA-256 fingerprint. Jarsight does not test " +
		"whether a key is valid."
	gitleaksIntro = "Token formats imported from gitleaks (MIT License): only those whose secret starts with a " +
		"fixed prefix, which are reliable in compiled code."
	secretFix = "Treat the credential as compromised: anyone who downloads the app can extract it. Revoke and " +
		"rotate it, then move the operation that needs it to your backend, which the app calls with the user's own " +
		"session. If the credential is harmless (already revoked, or without permissions), leave the finding out " +
		"with `--ignore-rule`."
	publicKeyFix = "This value is meant to ship in apps, or is a test key, so it is not a leak by itself. Restrict " +
		"it: API restrictions and app signatures for Google API keys, security rules for Firebase databases. Keep " +
		"test keys out of release builds."
)
