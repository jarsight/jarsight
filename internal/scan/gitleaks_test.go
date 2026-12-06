package scan

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/secrets"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
	"github.com/jarsight/jarsight/internal/testutil/regexsample"
)

// Reports credit gitleaks when one of its rules finds a secret.
func TestGitleaksNotice(t *testing.T) {
	var f struct {
		Rules []struct{ ID, Pattern string } `json:"rules"`
	}
	if err := json.Unmarshal(data.SecretsGitleaks, &f); err != nil {
		t.Fatal(err)
	}
	var sample string
	for _, r := range f.Rules {
		if r.ID == "gl-gitlab-pat" {
			s, err := regexsample.Generate(r.Pattern)
			if err != nil {
				t.Fatal(err)
			}
			sample = strings.TrimSpace(s)
		}
	}
	if sample == "" {
		t.Fatal("no rule gl-gitlab-pat")
	}
	path := apkgen.New().Add("AndroidManifest.xml", []byte("not binary xml")).DEX("classes.dex", sample).WriteFile(t)
	res, err := Run(context.Background(), []string{path}, Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Notices, secrets.Attribution()) {
		t.Errorf("notices = %q", res.Notices)
	}
}
