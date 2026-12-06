// Package android holds constants and low-level readers shared by the
// Android binary resource formats (binary XML and resources.arsc).
//
// The format is specified in AOSP's
// frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h.
package android

// NS is the namespace URI of android:* attributes.
const NS = "http://schemas.android.com/apk/res/android"

// Framework resource IDs of android:* attributes, from AOSP
// frameworks/base/core/res/res/values/public-final.xml.
//
// Android identifies manifest attributes by these IDs, not by their names:
// the names in the string pool can be renamed or blanked by obfuscators
// without changing how the system reads the manifest.
const (
	AttrLabel                        uint32 = 0x01010001
	AttrIcon                         uint32 = 0x01010002
	AttrName                         uint32 = 0x01010003
	AttrPermission                   uint32 = 0x01010006
	AttrReadPermission               uint32 = 0x01010007
	AttrWritePermission              uint32 = 0x01010008
	AttrProtectionLevel              uint32 = 0x01010009
	AttrEnabled                      uint32 = 0x0101000e
	AttrDebuggable                   uint32 = 0x0101000f
	AttrExported                     uint32 = 0x01010010
	AttrProcess                      uint32 = 0x01010011
	AttrTaskAffinity                 uint32 = 0x01010012
	AttrAuthorities                  uint32 = 0x01010018
	AttrGrantURIPermissions          uint32 = 0x0101001b
	AttrLaunchMode                   uint32 = 0x0101001d
	AttrScheme                       uint32 = 0x01010027
	AttrHost                         uint32 = 0x01010028
	AttrAllowTaskReparenting         uint32 = 0x01010204
	AttrMinSDKVersion                uint32 = 0x0101020c
	AttrVersionCode                  uint32 = 0x0101021b
	AttrVersionName                  uint32 = 0x0101021c
	AttrTargetSDKVersion             uint32 = 0x01010270
	AttrMaxSDKVersion                uint32 = 0x01010271
	AttrTestOnly                     uint32 = 0x01010272
	AttrAllowBackup                  uint32 = 0x01010280
	AttrExtractNativeLibs            uint32 = 0x010104ea
	AttrFullBackupContent            uint32 = 0x010104eb
	AttrUsesCleartextTraffic         uint32 = 0x010104ec
	AttrAutoVerify                   uint32 = 0x010104ee
	AttrNetworkSecurityConfig        uint32 = 0x01010527
	AttrCompileSDKVersion            uint32 = 0x01010572
	AttrCompileSDKVersionCodename    uint32 = 0x01010573
	AttrRequestLegacyExternalStorage uint32 = 0x01010603
	AttrDataExtractionRules          uint32 = 0x0101063e
)

// AttrIDs maps android:* attribute names to their resource IDs.
var AttrIDs = map[string]uint32{
	"label":                        AttrLabel,
	"icon":                         AttrIcon,
	"name":                         AttrName,
	"permission":                   AttrPermission,
	"readPermission":               AttrReadPermission,
	"writePermission":              AttrWritePermission,
	"protectionLevel":              AttrProtectionLevel,
	"enabled":                      AttrEnabled,
	"debuggable":                   AttrDebuggable,
	"exported":                     AttrExported,
	"process":                      AttrProcess,
	"taskAffinity":                 AttrTaskAffinity,
	"authorities":                  AttrAuthorities,
	"grantUriPermissions":          AttrGrantURIPermissions,
	"launchMode":                   AttrLaunchMode,
	"scheme":                       AttrScheme,
	"host":                         AttrHost,
	"allowTaskReparenting":         AttrAllowTaskReparenting,
	"minSdkVersion":                AttrMinSDKVersion,
	"versionCode":                  AttrVersionCode,
	"versionName":                  AttrVersionName,
	"targetSdkVersion":             AttrTargetSDKVersion,
	"maxSdkVersion":                AttrMaxSDKVersion,
	"testOnly":                     AttrTestOnly,
	"allowBackup":                  AttrAllowBackup,
	"extractNativeLibs":            AttrExtractNativeLibs,
	"fullBackupContent":            AttrFullBackupContent,
	"usesCleartextTraffic":         AttrUsesCleartextTraffic,
	"autoVerify":                   AttrAutoVerify,
	"networkSecurityConfig":        AttrNetworkSecurityConfig,
	"compileSdkVersion":            AttrCompileSDKVersion,
	"compileSdkVersionCodename":    AttrCompileSDKVersionCodename,
	"requestLegacyExternalStorage": AttrRequestLegacyExternalStorage,
	"dataExtractionRules":          AttrDataExtractionRules,
}
