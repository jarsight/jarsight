package manifest

import (
	"github.com/jarsight/jarsight/internal/finding"
)

// dangerousPermissions are the runtime permissions: platform permissions
// with protectionLevel "dangerous" in AOSP's frameworks/base/core/res/
// AndroidManifest.xml. They give access to private data or device
// features, and the user has to grant them.
var dangerousPermissions = map[string]bool{
	"android.permission.ACCEPT_HANDOVER":                 true,
	"android.permission.ACCESS_BACKGROUND_LOCATION":      true,
	"android.permission.ACCESS_COARSE_LOCATION":          true,
	"android.permission.ACCESS_FINE_LOCATION":            true,
	"android.permission.ACCESS_MEDIA_LOCATION":           true,
	"android.permission.ACTIVITY_RECOGNITION":            true,
	"android.permission.ANSWER_PHONE_CALLS":              true,
	"android.permission.BLUETOOTH_ADVERTISE":             true,
	"android.permission.BLUETOOTH_CONNECT":               true,
	"android.permission.BLUETOOTH_SCAN":                  true,
	"android.permission.BODY_SENSORS":                    true,
	"android.permission.BODY_SENSORS_BACKGROUND":         true,
	"android.permission.CALL_PHONE":                      true,
	"android.permission.CAMERA":                          true,
	"android.permission.GET_ACCOUNTS":                    true,
	"android.permission.NEARBY_WIFI_DEVICES":             true,
	"android.permission.POST_NOTIFICATIONS":              true,
	"android.permission.PROCESS_OUTGOING_CALLS":          true,
	"android.permission.RANGING":                         true,
	"android.permission.READ_CALENDAR":                   true,
	"android.permission.READ_CALL_LOG":                   true,
	"android.permission.READ_CELL_BROADCASTS":            true,
	"android.permission.READ_CONTACTS":                   true,
	"android.permission.READ_EXTERNAL_STORAGE":           true,
	"android.permission.READ_MEDIA_AUDIO":                true,
	"android.permission.READ_MEDIA_IMAGES":               true,
	"android.permission.READ_MEDIA_VIDEO":                true,
	"android.permission.READ_MEDIA_VISUAL_USER_SELECTED": true,
	"android.permission.READ_PHONE_NUMBERS":              true,
	"android.permission.READ_PHONE_STATE":                true,
	"android.permission.READ_SMS":                        true,
	"android.permission.RECEIVE_MMS":                     true,
	"android.permission.RECEIVE_SMS":                     true,
	"android.permission.RECEIVE_WAP_PUSH":                true,
	"android.permission.RECORD_AUDIO":                    true,
	"android.permission.SEND_SMS":                        true,
	"android.permission.USE_SIP":                         true,
	"android.permission.UWB_RANGING":                     true,
	"android.permission.WRITE_CALENDAR":                  true,
	"android.permission.WRITE_CALL_LOG":                  true,
	"android.permission.WRITE_CONTACTS":                  true,
	"android.permission.WRITE_EXTERNAL_STORAGE":          true,
	"com.android.voicemail.permission.ADD_VOICEMAIL":     true,
}

// specialPermissions are granted by the user in the system settings
// ("special app access") or are restricted by Google Play policy, and
// give broad access: drawing over other apps, installing apps, reading
// all files or the list of installed apps.
var specialPermissions = map[string]bool{
	"android.permission.MANAGE_EXTERNAL_STORAGE":  true,
	"android.permission.PACKAGE_USAGE_STATS":      true,
	"android.permission.QUERY_ALL_PACKAGES":       true,
	"android.permission.REQUEST_INSTALL_PACKAGES": true,
	"android.permission.SYSTEM_ALERT_WINDOW":      true,
	"android.permission.WRITE_SETTINGS":           true,
}

// Classify returns the requested permissions with their protection:
// finding.PermissionDangerous, finding.PermissionSpecial or "".
func Classify(names []string) []finding.Permission {
	out := make([]finding.Permission, 0, len(names))
	for _, n := range names {
		p := finding.Permission{Name: n}
		switch {
		case dangerousPermissions[n]:
			p.Protection = finding.PermissionDangerous
		case specialPermissions[n]:
			p.Protection = finding.PermissionSpecial
		}
		out = append(out, p)
	}
	return out
}
