package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jarsight/jarsight/internal/vuln"
)

func newDBCommand(info BuildInfo) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "db",
		Short: "Manage the offline vulnerability database",
		Long: `Manage the offline vulnerability database.

"jarsight scan --offline" makes no network requests: it looks up
vulnerabilities in a local copy of the OSV.dev data, which "jarsight db
update" downloads. Maven (Android libraries) is downloaded by default;
add npm for Cordova plugins (about 250 MB to download).

The database is kept in the user cache directory, or in $JARSIGHT_CACHE_DIR/db,
or in --db-dir. In CI, cache that directory between runs and update it
once a day.`,
	}
	cmd.AddCommand(newDBUpdateCommand(info), newDBStatusCommand())
	return cmd
}

func newDBUpdateCommand(info BuildInfo) *cobra.Command {
	var dir string
	var ecosystems []string
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Download the vulnerability data from OSV.dev",
		Long: `Download the vulnerability data from OSV.dev.

Without --ecosystem, the ecosystems already in the database are updated,
and Maven if there are none.`,
		Example: `  jarsight db update
  jarsight db update --ecosystem Maven,npm
  jarsight db update --db-dir .jarsight-db`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir = dbDir(dir)
			if dir == "" {
				return errors.New("no cache directory: use --db-dir")
			}
			ecos, err := dbEcosystems(dir, ecosystems)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Downloading %s from OSV.dev into %s...\n", strings.Join(ecos, ", "), dir)
			db, err := vuln.UpdateDB(cmd.Context(), dir, ecos, vuln.UpdateOptions{
				BaseURL:   os.Getenv("JARSIGHT_OSV_EXPORT_URL"), // e.g. a mirror; empty means OSV.dev
				UserAgent: "jarsight/" + info.Version,
			})
			if err != nil {
				return fmt.Errorf("db update: %w", err)
			}
			printDBInfo(cmd, dir, db, time.Now())
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "db-dir", "", "database directory (default: the user cache directory)")
	cmd.Flags().StringSliceVar(&ecosystems, "ecosystem", nil,
		"ecosystems to download ("+strings.Join(vuln.DBEcosystems, ", ")+"; repeatable or comma-separated)")
	return cmd
}

func newDBStatusCommand() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show what the offline vulnerability database holds and how old it is",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir = dbDir(dir)
			db, err := vuln.OpenDB(dir)
			if err != nil {
				return fmt.Errorf("%s: %w", dir, err)
			}
			printDBInfo(cmd, dir, &db.Info, time.Now())
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "db-dir", "", "database directory (default: the user cache directory)")
	return cmd
}

func dbDir(dir string) string {
	if dir != "" {
		return dir
	}
	return vuln.DefaultDBDir()
}

// dbEcosystems returns the ecosystems to update: those given, else those
// already in the database, else Maven.
func dbEcosystems(dir string, given []string) ([]string, error) {
	var out []string
	for _, g := range given {
		g = strings.TrimSpace(g)
		i := slices.IndexFunc(vuln.DBEcosystems, func(e string) bool { return strings.EqualFold(e, g) })
		if i < 0 {
			return nil, fmt.Errorf("invalid --ecosystem %q (valid: %s)", g, strings.Join(vuln.DBEcosystems, ", "))
		}
		if !slices.Contains(out, vuln.DBEcosystems[i]) {
			out = append(out, vuln.DBEcosystems[i])
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	if db, err := vuln.OpenDB(dir); err == nil {
		for _, e := range vuln.DBEcosystems {
			if _, ok := db.Info.Ecosystems[e]; ok {
				out = append(out, e)
			}
		}
	}
	if len(out) == 0 {
		out = []string{"Maven"}
	}
	return out, nil
}

func printDBInfo(cmd *cobra.Command, dir string, info *vuln.DBInfo, now time.Time) {
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "Offline vulnerability database: %s\n", dir)
	for _, eco := range vuln.DBEcosystems {
		e, ok := info.Ecosystems[eco]
		if !ok {
			continue
		}
		fmt.Fprintf(w, "  %-6s %6d records · published by OSV.dev %s · downloaded %s (%s)\n", eco, e.Records,
			e.Published.Format("2006-01-02 15:04 MST"), e.Downloaded.Format("2006-01-02 15:04 MST"), age(now.Sub(e.Downloaded)))
	}
	if now.Sub(info.Oldest()) > vuln.StaleAfter {
		fmt.Fprintln(w, "  Older than a week: run \"jarsight db update\".")
	}
	fmt.Fprintln(w, "Data from OSV.dev (https://osv.dev), which aggregates sources such as the GitHub Advisory Database (CC-BY 4.0).")
}

func age(d time.Duration) string {
	switch {
	case d < time.Hour:
		return "less than an hour ago"
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}
