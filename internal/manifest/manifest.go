// Package manifest decodes AndroidManifest.xml and the network security
// configuration it references, and checks them for insecure settings.
package manifest

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/arsc"
	"github.com/jarsight/jarsight/internal/android/axml"
)

// Android API levels at which relevant defaults changed.
const (
	// APINougat: user-installed CAs are no longer trusted by default and
	// network security configuration files are supported (Android 7.0).
	APINougat = 24
	// APIPie: cleartext traffic is disabled by default (Android 9).
	APIPie = 28
	// APIS: components with intent filters must declare android:exported
	// (Android 12).
	APIS = 31
	// APIJellyBeanMR1 and below export content providers by default.
	APIJellyBeanMR1 = 16
)

// Protection levels of <permission> (base values, without flags).
const (
	ProtectionNormal    = 0
	ProtectionDangerous = 1
	ProtectionSignature = 2
)

// Component kinds.
const (
	KindActivity      = "activity"
	KindActivityAlias = "activity-alias"
	KindService       = "service"
	KindReceiver      = "receiver"
	KindProvider      = "provider"
)

// Activity launch modes (android:launchMode).
const (
	LaunchStandard              = 0
	LaunchSingleTop             = 1
	LaunchSingleTask            = 2
	LaunchSingleInstance        = 3
	LaunchSingleInstancePerTask = 4
)

var launchModes = map[string]int{
	"standard":              LaunchStandard,
	"singleTop":             LaunchSingleTop,
	"singleTask":            LaunchSingleTask,
	"singleInstance":        LaunchSingleInstance,
	"singleInstancePerTask": LaunchSingleInstancePerTask,
}

// IntentFilter is an <intent-filter> of a component.
type IntentFilter struct {
	Actions    []string
	Categories []string
	// Schemes and Hosts come from the filter's <data> elements, which
	// Android combines: every scheme goes with every host.
	Schemes []string
	Hosts   []string
	// AutoVerify is android:autoVerify="true": the app asks Android to
	// verify that it owns the hosts of its web links (App Links).
	AutoVerify bool
	Line       uint32
}

// IsWebLink reports whether the filter opens http or https links from a
// browser (a "deep link" with a web URL).
func (f *IntentFilter) IsWebLink() bool {
	if !slices.Contains(f.Actions, "android.intent.action.VIEW") || !slices.Contains(f.Categories, "android.intent.category.BROWSABLE") {
		return false
	}
	return slices.ContainsFunc(f.Schemes, func(s string) bool {
		s = strings.ToLower(s)
		return s == "http" || s == "https"
	})
}

// Component is an activity, activity-alias, service, receiver or provider.
type Component struct {
	Kind string
	// Name is the fully qualified class name.
	Name string
	// Exported is the explicit android:exported value, or nil if absent.
	Exported        *bool
	Permission      string
	ReadPermission  string
	WritePermission string
	Authorities     string
	// TaskAffinity is android:taskAffinity, nil when absent (the activity
	// then takes the application's affinity, by default the package name).
	TaskAffinity *string
	// LaunchMode is android:launchMode (LaunchStandard when absent).
	LaunchMode           int
	AllowTaskReparenting *bool
	IntentFilters        []IntentFilter
	Line                 uint32
}

// IsLauncher reports whether the component is a launcher entry point
// (MAIN action and LAUNCHER category), which is exported by design.
func (c *Component) IsLauncher() bool {
	for _, f := range c.IntentFilters {
		if slices.Contains(f.Actions, "android.intent.action.MAIN") && slices.Contains(f.Categories, "android.intent.category.LAUNCHER") {
			return true
		}
	}
	return false
}

// Permission is a <permission> declared by the app.
type Permission struct {
	Name string
	// ProtectionLevel is the base protection level (normal, dangerous,
	// signature...), without flags.
	ProtectionLevel int
}

// Application holds the <application> attributes relevant to security.
// Boolean attributes are nil when absent.
type Application struct {
	Debuggable           *bool
	AllowBackup          *bool
	UsesCleartextTraffic *bool
	// BackupRules reports whether fullBackupContent or dataExtractionRules
	// restrict what is backed up.
	BackupRules bool
	// NetworkSecurityConfig is the attribute value (normally a reference
	// to an XML resource); its Type is TypeNull when absent.
	NetworkSecurityConfig android.Value
	Permission            string
	TestOnly              *bool
	// RequestLegacyExternalStorage opts out of scoped storage on Android 10.
	RequestLegacyExternalStorage *bool
	// TaskAffinity is the application's android:taskAffinity, nil when
	// absent (the package name is then the default affinity).
	TaskAffinity         *string
	AllowTaskReparenting *bool
	Components           []Component
	Line                 uint32
}

// Manifest is the decoded AndroidManifest.xml.
type Manifest struct {
	Package string
	// Split is the split name ("config.arm64_v8a", "feature_x") of a split
	// APK, empty for the base APK.
	Split       string
	VersionCode string
	VersionName string
	// MinSDK is android:minSdkVersion, or 1 (Android's default) if absent.
	MinSDK int
	// TargetSDK is android:targetSdkVersion, or MinSDK if absent.
	TargetSDK   int
	Application Application
	// Permissions declared by the app, by name.
	Permissions map[string]Permission
	// UsesPermissions are the permissions the app requests
	// (<uses-permission> and <uses-permission-sdk-23>), in manifest order.
	UsesPermissions []string
}

// decoder turns an axml.Document into a Manifest, resolving resource
// references through the resource table when available.
type decoder struct {
	table    *arsc.Table // may be nil
	warnings []string
}

func (d *decoder) warn(format string, args ...any) {
	d.warnings = append(d.warnings, fmt.Sprintf(format, args...))
}

// resolve follows a reference attribute to its value.
func (d *decoder) resolve(el *axml.Element, a axml.Attr) (android.Value, bool) {
	v := a.Value
	if !v.IsReference() {
		return v, true
	}
	if d.table == nil {
		d.warn("<%s> attribute %#x references resource %#x, but there is no resource table", el.Name, a.ResID, v.Data)
		return v, false
	}
	r, ok := d.table.Resolve(v)
	if !ok {
		d.warn("<%s> attribute %#x: cannot resolve resource %#x", el.Name, a.ResID, v.Data)
	}
	return r, ok
}

// boolAttr reads a boolean like TypedArray.getBoolean does.
func (d *decoder) boolAttr(el *axml.Element, id uint32) *bool {
	a, ok := el.AttrByID(id)
	if !ok {
		return nil
	}
	v, ok := d.resolve(el, a)
	if !ok {
		return nil
	}
	b, ok := valueBool(v)
	if !ok {
		return nil
	}
	return &b
}

// valueBool coerces a value to a boolean as Android does.
func valueBool(v android.Value) (b, ok bool) {
	switch v.Type {
	case android.TypeIntBool, android.TypeIntDec, android.TypeIntHex:
		return v.Data != 0, true
	case android.TypeString:
		// XmlUtils.convertValueToBoolean
		return v.Str == "1" || v.Str == "true" || v.Str == "TRUE", true
	}
	return false, false
}

// intAttr reads an integer attribute.
func (d *decoder) intAttr(el *axml.Element, id uint32) (int, bool) {
	a, ok := el.AttrByID(id)
	if !ok {
		return 0, false
	}
	v, ok := d.resolve(el, a)
	if !ok {
		return 0, false
	}
	switch v.Type {
	case android.TypeIntDec, android.TypeIntHex:
		return int(int32(v.Data)), true // #nosec G115 -- Res_value ints are signed
	case android.TypeString:
		n, err := strconv.Atoi(strings.TrimSpace(v.Str))
		return n, err == nil
	}
	return 0, false
}

// optStrAttr reads a string attribute, telling an absent attribute (nil)
// from an empty one.
func (d *decoder) optStrAttr(el *axml.Element, id uint32) *string {
	if _, ok := el.AttrByID(id); !ok {
		return nil
	}
	s := d.strAttr(el, id)
	return &s
}

// launchMode reads android:launchMode, an enum aapt2 stores as an integer.
func (d *decoder) launchMode(el *axml.Element) int {
	if n, ok := d.intAttr(el, android.AttrLaunchMode); ok {
		return n
	}
	return launchModes[d.strAttr(el, android.AttrLaunchMode)]
}

// strAttr reads an attribute as a string.
func (d *decoder) strAttr(el *axml.Element, id uint32) string {
	a, ok := el.AttrByID(id)
	if !ok {
		return ""
	}
	v, ok := d.resolve(el, a)
	if !ok {
		return ""
	}
	switch v.Type {
	case android.TypeString:
		return v.Str
	case android.TypeIntDec:
		return strconv.Itoa(int(int32(v.Data))) // #nosec G115 -- Res_value ints are signed
	case android.TypeIntHex:
		return fmt.Sprintf("0x%x", v.Data)
	case android.TypeIntBool:
		return strconv.FormatBool(v.Data != 0)
	}
	return v.Str
}

// decode builds a Manifest from a parsed AndroidManifest.xml.
func (d *decoder) decode(doc *axml.Document) (*Manifest, error) {
	root := doc.Root
	if root.Name != "manifest" {
		return nil, fmt.Errorf("root element is <%s>, not <manifest>", root.Name)
	}
	m := &Manifest{Permissions: map[string]Permission{}}
	if a, ok := root.AttrByName("", "package"); ok {
		m.Package = a.Value.Str
	}
	if a, ok := root.AttrByName("", "split"); ok {
		m.Split = a.Value.Str
	}
	m.VersionCode = d.strAttr(root, android.AttrVersionCode)
	m.VersionName = d.strAttr(root, android.AttrVersionName)

	m.MinSDK, m.TargetSDK = 1, 0
	for _, sdk := range root.ChildrenNamed("uses-sdk") {
		if n, ok := d.intAttr(sdk, android.AttrMinSDKVersion); ok {
			m.MinSDK = n
		}
		if n, ok := d.intAttr(sdk, android.AttrTargetSDKVersion); ok {
			m.TargetSDK = n
		}
	}
	if m.TargetSDK == 0 {
		m.TargetSDK = m.MinSDK
	}

	for _, p := range root.ChildrenNamed("permission") {
		name := d.strAttr(p, android.AttrName)
		if name == "" {
			continue
		}
		level, _ := d.intAttr(p, android.AttrProtectionLevel) // default: normal
		m.Permissions[name] = Permission{Name: name, ProtectionLevel: level & 0xF}
	}

	seen := map[string]bool{}
	for _, el := range root.Children {
		if el.Name != "uses-permission" && el.Name != "uses-permission-sdk-23" {
			continue
		}
		if name := d.strAttr(el, android.AttrName); name != "" && !seen[name] {
			seen[name] = true
			m.UsesPermissions = append(m.UsesPermissions, name)
		}
	}

	apps := root.ChildrenNamed("application")
	if len(apps) > 1 {
		d.warn("manifest has %d <application> elements; only the first is used", len(apps))
	}
	if len(apps) > 0 {
		m.Application = d.decodeApplication(apps[0], m.Package)
	}
	return m, nil
}

func (d *decoder) decodeApplication(el *axml.Element, pkg string) Application {
	app := Application{
		Debuggable:                   d.boolAttr(el, android.AttrDebuggable),
		AllowBackup:                  d.boolAttr(el, android.AttrAllowBackup),
		UsesCleartextTraffic:         d.boolAttr(el, android.AttrUsesCleartextTraffic),
		Permission:                   d.strAttr(el, android.AttrPermission),
		TestOnly:                     d.boolAttr(el, android.AttrTestOnly),
		RequestLegacyExternalStorage: d.boolAttr(el, android.AttrRequestLegacyExternalStorage),
		TaskAffinity:                 d.optStrAttr(el, android.AttrTaskAffinity),
		AllowTaskReparenting:         d.boolAttr(el, android.AttrAllowTaskReparenting),
		Line:                         el.Line,
	}
	_, hasFull := el.AttrByID(android.AttrFullBackupContent)
	_, hasRules := el.AttrByID(android.AttrDataExtractionRules)
	app.BackupRules = hasFull || hasRules
	if a, ok := el.AttrByID(android.AttrNetworkSecurityConfig); ok {
		app.NetworkSecurityConfig = a.Value
	}

	for _, c := range el.Children {
		switch c.Name {
		case KindActivity, KindActivityAlias, KindService, KindReceiver, KindProvider:
		default:
			continue
		}
		comp := Component{
			Kind:            c.Name,
			Name:            className(pkg, d.strAttr(c, android.AttrName)),
			Exported:        d.boolAttr(c, android.AttrExported),
			Permission:      d.strAttr(c, android.AttrPermission),
			ReadPermission:  d.strAttr(c, android.AttrReadPermission),
			WritePermission: d.strAttr(c, android.AttrWritePermission),
			Authorities:     d.strAttr(c, android.AttrAuthorities),
			Line:            c.Line,
		}
		if c.Name == KindActivity || c.Name == KindActivityAlias {
			comp.TaskAffinity = d.optStrAttr(c, android.AttrTaskAffinity)
			comp.LaunchMode = d.launchMode(c)
			comp.AllowTaskReparenting = d.boolAttr(c, android.AttrAllowTaskReparenting)
		}
		for _, f := range c.ChildrenNamed("intent-filter") {
			filter := IntentFilter{Line: f.Line}
			if v := d.boolAttr(f, android.AttrAutoVerify); v != nil {
				filter.AutoVerify = *v
			}
			for _, data := range f.ChildrenNamed("data") {
				if s := d.strAttr(data, android.AttrScheme); s != "" {
					filter.Schemes = append(filter.Schemes, s)
				}
				if h := d.strAttr(data, android.AttrHost); h != "" {
					filter.Hosts = append(filter.Hosts, h)
				}
			}
			for _, a := range f.ChildrenNamed("action") {
				filter.Actions = append(filter.Actions, d.strAttr(a, android.AttrName))
			}
			for _, cat := range f.ChildrenNamed("category") {
				filter.Categories = append(filter.Categories, d.strAttr(cat, android.AttrName))
			}
			comp.IntentFilters = append(comp.IntentFilters, filter)
		}
		app.Components = append(app.Components, comp)
	}
	return app
}

// className expands a component name the way PackageParser.buildClassName
// does: ".Foo" and "Foo" are relative to the package.
func className(pkg, name string) string {
	switch {
	case name == "":
		return ""
	case strings.HasPrefix(name, "."):
		return pkg + name
	case !strings.Contains(name, "."):
		return pkg + "." + name
	}
	return name
}
