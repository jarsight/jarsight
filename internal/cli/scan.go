package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/jarsight/jarsight/internal/config"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/report"
	"github.com/jarsight/jarsight/internal/scan"
	"github.com/jarsight/jarsight/internal/vuln"
)

// Output formats supported by the scan command.
const (
	FormatTable     = "table"
	FormatJSON      = "json"
	FormatSARIF     = "sarif"
	FormatCycloneDX = "cyclonedx"
)

var supportedFormats = []string{FormatTable, FormatJSON, FormatSARIF, FormatCycloneDX}

// scanFlags holds the raw flag values of the scan command.
type scanFlags struct {
	format         string
	output         string
	severity       string
	exitCode       int
	offline        bool
	listComponents bool
	showWarnings   bool
	ignoreRules    []string
	mapping        string
	dbDir          string
	config         string
}

// scanConfig is the validated configuration of a scan.
type scanConfig struct {
	Targets     []string
	Format      string
	Output      string           // empty means stdout
	MinSeverity finding.Severity // report findings at or above this level
	ExitCode    int
	Offline     bool
	// Table format only: list components and warnings instead of
	// counting them.
	ListComponents bool
	ShowWarnings   bool
	// IgnoreRules are rule, advisory or CVE IDs whose findings are left
	// out of the report and the exit code.
	IgnoreRules []string
	// Mapping is the app's R8/ProGuard mapping file, "" for none.
	Mapping string
	// DBDir is the offline vulnerability database.
	DBDir string
	// Config is the configuration file read, "" for none.
	Config string
	// Expired are the ignore entries of the configuration file whose
	// date has passed: their findings are reported again.
	Expired []config.Ignore
}

func newScanCommand(info BuildInfo) *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "scan [flags] <app.apk|app.aab> [split.apk...]",
		Short: "Statically analyze a mobile application package",
		Long: `Statically analyze an Android app.

The app can be one APK, a base APK followed by its split APKs (as pulled
from a device with "adb shell pm path"), a file holding them (.apks from
bundletool, .xapk, .apkm), or an Android App Bundle (.aab).

For obfuscated release builds, give the build's R8 mapping file with
--mapping to recognize renamed classes. App bundles carry their own.

Options can also be kept in .jarsight.yaml in the current directory (or
the file given with --config); flags take precedence over it. With
--offline, vulnerabilities are looked up in the database that
"jarsight db update" downloads.`,
		Example: `  jarsight scan app.apk
  jarsight scan app-release.aab
  jarsight scan --mapping app/build/outputs/mapping/release/mapping.txt app-release.apk
  jarsight scan base.apk split_config.arm64_v8a.apk split_config.en.apk
  jarsight scan app.xapk
  jarsight scan --format sarif --output results.sarif app.apk
  jarsight scan --severity high --exit-code 1 app.apk
  jarsight scan --offline --format cyclonedx app.apk
  jarsight scan --config ci/jarsight.yaml app.apk
  jarsight scan --ignore-rule JRS-MANIFEST-006,CVE-2021-0341 app.apk`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			file, err := loadConfig(cmd, &f)
			if err != nil {
				return err
			}
			var expired []config.Ignore
			if file != nil {
				expired = f.apply(cmd.Flags(), file, time.Now())
			}
			cfg, err := f.validate(args...)
			if err != nil {
				return err
			}
			cfg.Expired = expired
			if file != nil {
				cfg.Config = file.Path
			}
			return runScan(cmd, cfg, info)
		},
	}

	fl := cmd.Flags()
	fl.StringVarP(&f.format, "format", "f", FormatTable,
		"output format ("+strings.Join(supportedFormats, ", ")+")")
	fl.StringVarP(&f.output, "output", "o", "",
		"write the report to this file instead of stdout")
	fl.StringVarP(&f.severity, "severity", "s", finding.SeverityUnknown.String(),
		"minimum severity to report: findings at this level or above are shown ("+severityChoices()+")")
	fl.IntVar(&f.exitCode, "exit-code", 0,
		"exit code to return when findings at or above --severity are reported (default 0: always succeed)")
	fl.BoolVar(&f.offline, "offline", false,
		"do not make any network requests: look up vulnerabilities in the offline database (see \"jarsight db update\")")
	fl.StringVar(&f.dbDir, "db-dir", "",
		"offline vulnerability database directory (default: the user cache directory)")
	fl.StringVar(&f.config, "config", "",
		"configuration file (default: .jarsight.yaml in the current directory, if present)")
	fl.BoolVar(&f.listComponents, "list-components", false,
		"table format: list every detected component, not just how many there are")
	fl.BoolVar(&f.showWarnings, "show-warnings", false,
		"table format: list the scan warnings, not just how many there are")
	fl.StringSliceVar(&f.ignoreRules, "ignore-rule", nil,
		"leave out findings of these rule, advisory or CVE IDs, once reviewed and accepted (repeatable or comma-separated)")
	fl.StringVar(&f.mapping, "mapping", "",
		"the build's R8/ProGuard mapping file (mapping.txt), to recognize classes renamed by obfuscation; it must belong to the same build")
	return cmd
}

// reRuleID matches the IDs --ignore-rule accepts: Jarsight rules, OSV and
// Retire.js advisories, CVEs.
var reRuleID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+$`)

func severityChoices() string {
	names := make([]string, 0, len(finding.AllSeverities()))
	for _, s := range finding.AllSeverities() {
		names = append(names, s.String())
	}
	return strings.Join(names, ", ")
}

func (f *scanFlags) validate(targets ...string) (*scanConfig, error) {
	format := strings.ToLower(strings.TrimSpace(f.format))
	if !slices.Contains(supportedFormats, format) {
		return nil, fmt.Errorf("invalid --format %q (valid: %s)", f.format, strings.Join(supportedFormats, ", "))
	}
	minSeverity, err := finding.ParseSeverity(f.severity)
	if err != nil {
		return nil, fmt.Errorf("invalid --severity: %w", err)
	}
	if f.exitCode < 0 || f.exitCode > 255 {
		return nil, fmt.Errorf("invalid --exit-code %d (must be between 0 and 255)", f.exitCode)
	}
	var ignore []string
	for _, id := range f.ignoreRules {
		id = strings.TrimSpace(id)
		if !reRuleID.MatchString(id) {
			return nil, fmt.Errorf("invalid --ignore-rule %q (expected an ID such as JRS-MANIFEST-006, GHSA-xxxx-xxxx-xxxx or CVE-2021-0341)", id)
		}
		ignore = append(ignore, id)
	}
	output := f.output
	if output == "-" {
		output = ""
	}

	for _, target := range targets {
		info, err := os.Stat(target)
		if err != nil {
			return nil, fmt.Errorf("cannot read target: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("target %q is not a regular file", target)
		}
	}
	if f.mapping != "" {
		info, err := os.Stat(f.mapping)
		if err != nil {
			return nil, fmt.Errorf("cannot read --mapping: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("--mapping %q is not a regular file", f.mapping)
		}
	}

	return &scanConfig{
		Targets:     targets,
		Format:      format,
		Output:      output,
		MinSeverity: minSeverity,
		ExitCode:    f.exitCode,
		Offline:     f.offline,

		ListComponents: f.listComponents,
		ShowWarnings:   f.showWarnings,
		IgnoreRules:    ignore,
		Mapping:        f.mapping,
		DBDir:          dbDir(f.dbDir),
	}, nil
}

// runScan scans the target, writes the report and turns findings at or
// above the severity threshold into the requested exit code.
func runScan(cmd *cobra.Command, cfg *scanConfig, info BuildInfo) (err error) {
	if !report.Supported(cfg.Format) {
		return fmt.Errorf("--format %s is not implemented yet", cfg.Format)
	}
	opts := scan.Options{
		Offline: cfg.Offline,
		Mapping: cfg.Mapping,
		DBDir:   cfg.DBDir,
		Vuln: vuln.Options{
			BaseURL:   os.Getenv("JARSIGHT_OSV_URL"), // e.g. a mirror; empty means api.osv.dev
			CacheDir:  vuln.DefaultCacheDir(),
			UserAgent: "jarsight/" + info.Version,
		},
	}
	res, err := scan.Run(cmd.Context(), cfg.Targets, opts)
	if err != nil {
		return fmt.Errorf("scan %s: %w", strings.Join(cfg.Targets, " "), err)
	}

	if len(cfg.IgnoreRules) > 0 {
		n := res.Ignore(cfg.IgnoreRules)
		how := "--ignore-rule"
		if cfg.Config != "" {
			how = "--ignore-rule and " + filepath.Base(cfg.Config)
		}
		res.Notices = append(res.Notices, fmt.Sprintf("%d findings left out with %s %s.", n, how, strings.Join(cfg.IgnoreRules, ",")))
	}
	for _, ig := range cfg.Expired {
		res.Warnings = append(res.Warnings, finding.Warning{Path: filepath.Base(cfg.Config), Message: fmt.Sprintf(
			"the ignore entry for %s expired on %s: its findings are reported again", ig.ID, ig.Expires.Format(time.DateOnly))})
	}

	w := cmd.OutOrStdout()
	color := useColor(w)
	if cfg.Output != "" {
		f, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- path chosen by the user
		if err != nil {
			return fmt.Errorf("cannot write report: %w", err)
		}
		defer func() {
			if cerr := f.Close(); cerr != nil && err == nil {
				err = fmt.Errorf("cannot write report: %w", cerr)
			}
		}()
		w, color = f, false
	}

	ropts := report.Options{MinSeverity: cfg.MinSeverity, ToolVersion: info.Version, Color: color,
		ListComponents: cfg.ListComponents, ShowWarnings: cfg.ShowWarnings}
	if err := report.Write(w, cfg.Format, res, ropts); err != nil {
		return fmt.Errorf("cannot write report: %w", err)
	}
	if cfg.ExitCode != 0 && len(res.Filter(cfg.MinSeverity)) > 0 {
		return &ExitError{Code: cfg.ExitCode}
	}
	return nil
}

// loadConfig reads the file given with --config, or .jarsight.yaml in the
// current directory; nil if there is none.
func loadConfig(cmd *cobra.Command, f *scanFlags) (*config.File, error) {
	path := f.config
	if !cmd.Flags().Changed("config") {
		path = config.Find(".")
	}
	if path == "" {
		return nil, nil
	}
	c, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("configuration file: %w", err)
	}
	return c, nil
}

// apply takes the options of the configuration file that were not given
// as flags, and returns the ignore entries that have expired.
func (f *scanFlags) apply(fl *pflag.FlagSet, c *config.File, now time.Time) (expired []config.Ignore) {
	set := func(name string, dst *string, v string) {
		if v != "" && !fl.Changed(name) {
			*dst = v
		}
	}
	setBool := func(name string, dst *bool, v *bool) {
		if v != nil && !fl.Changed(name) {
			*dst = *v
		}
	}
	set("format", &f.format, c.Format)
	set("output", &f.output, c.Output)
	set("severity", &f.severity, c.Severity)
	set("db-dir", &f.dbDir, c.DBDir)
	set("mapping", &f.mapping, c.Mapping)
	setBool("offline", &f.offline, c.Offline)
	setBool("list-components", &f.listComponents, c.ListComponents)
	setBool("show-warnings", &f.showWarnings, c.ShowWarnings)
	if c.ExitCode != nil && !fl.Changed("exit-code") {
		f.exitCode = *c.ExitCode
	}
	// Ignore entries add to --ignore-rule.
	for _, ig := range c.Ignore {
		if ig.Expired(now) {
			expired = append(expired, ig)
		} else if !slices.Contains(f.ignoreRules, ig.ID) {
			f.ignoreRules = append(f.ignoreRules, ig.ID)
		}
	}
	return expired
}

// useColor reports whether w is an interactive terminal that should get
// ANSI colors (see https://no-color.org).
func useColor(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
