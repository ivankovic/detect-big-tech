package bigtechdetector_test

import (
	"encoding/json"
	"os"
	"testing"

	btd "github.com/OWNER/detect-big-tech/go"
)

// TestDifferentialHarness evaluates the cases tools/differential.py generated and writes the
// results for comparison with the other languages. It does nothing unless BTD_DIFF_IN is set.
func TestDifferentialHarness(t *testing.T) {
	in, out := os.Getenv("BTD_DIFF_IN"), os.Getenv("BTD_DIFF_OUT")
	if in == "" {
		t.Skip("run by tools/differential.py")
	}
	raw, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Cases []fixtureCase }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// The comparison form tools/differential.py builds for every language.
	type match struct {
		RuleID     string   `json:"rule_id"`
		Company    string   `json:"company"`
		Kind       string   `json:"kind"`
		Platform   *string  `json:"platform"`
		Service    *string  `json:"service"`
		Confidence string   `json:"confidence"`
		Evidence   string   `json:"evidence"`
		References []string `json:"references"`
	}
	type result struct {
		IsBigTech     bool    `json:"is_big_tech"`
		Company       *string `json:"company"`
		IsPublicCloud bool    `json:"is_public_cloud"`
		Mode          string  `json:"mode"`
		Matches       []match `json:"matches"`
	}
	null := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	results := make([]result, 0, len(doc.Cases))
	for _, c := range doc.Cases {
		env := &btd.FakeEnvironment{Env: c.Env, Files: c.Files}
		if c.Hostname != nil {
			env.Host = *c.Hostname
		}
		tr, res := &fakeTransport{entries: c.HTTP}, &fakeResolver{table: c.DNS}
		d, err := btd.DetectWith(btd.Options{PublicCloud: c.Options.PublicCloud, Active: c.Options.Active,
			MinConfidence: c.Options.MinConfidence, Environment: env, Transport: tr.do, Resolver: res.resolve})
		if err != nil {
			t.Fatal(err)
		}
		r := result{d.IsBigTech, null(d.Company), d.IsPublicCloud, d.Mode, []match{}}
		for _, m := range d.Matches {
			r.Matches = append(r.Matches, match{m.RuleID, m.Company, m.Kind, null(m.Platform), null(m.Service),
				m.Confidence, m.Evidence, m.References})
		}
		results = append(results, r)
	}
	b, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
