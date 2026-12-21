package bigtechdetector_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	btd "github.com/OWNER/detect-big-tech/go"
)

// The shared conformance suite (docs/spec.md §8): every language runs these same cases.

type httpEntry struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type fixtureCase struct {
	Name     string              `json:"name"`
	Env      map[string]string   `json:"env"`
	Files    map[string]string   `json:"files"`
	Hostname *string             `json:"hostname"`
	HTTP     []httpEntry         `json:"http"`
	DNS      map[string][]string `json:"dns"`
	Options  struct {
		PublicCloud   bool   `json:"public_cloud"`
		Active        bool   `json:"active"`
		MinConfidence string `json:"min_confidence"`
	} `json:"options"`
	Expect struct {
		Company       *string           `json:"company"`
		IsPublicCloud bool              `json:"is_public_cloud"`
		RuleIDs       []string          `json:"rule_ids"`
		Evidence      map[string]string `json:"evidence"`
		Mode          string            `json:"mode"`
	} `json:"expect"`
}

func loadCases(t *testing.T) []fixtureCase {
	t.Helper()
	var cases []fixtureCase
	root := filepath.Join("..", "spec", "fixtures")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc struct{ Cases []fixtureCase }
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		cases = append(cases, doc.Cases...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

// fakeTransport answers requests that exactly match a fixture entry; anything else fails.
type fakeTransport struct {
	mu      sync.Mutex
	entries []httpEntry
	calls   []string
}

func (f *fakeTransport) do(method, url string, _ map[string]string, _ time.Duration) *btd.Response {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, method+" "+url)
	for _, e := range f.entries {
		if e.Method == method && e.URL == url {
			h := map[string]string{}
			for k, v := range e.Headers {
				h[strings.ToLower(k)] = v
			}
			return &btd.Response{Status: e.Status, Headers: h, Body: e.Body}
		}
	}
	return nil
}

type fakeResolver struct {
	mu    sync.Mutex
	table map[string][]string
	calls []string
}

func (f *fakeResolver) resolve(name string, _ time.Duration) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
	return f.table[name]
}

func TestConformance(t *testing.T) {
	cases := loadCases(t)
	if len(cases) < 300 {
		t.Fatalf("only %d conformance cases found", len(cases))
	}
	for _, c := range cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			env := &btd.FakeEnvironment{Env: c.Env, Files: c.Files}
			if c.Hostname != nil {
				env.Host = *c.Hostname
			}
			tr := &fakeTransport{entries: c.HTTP}
			res := &fakeResolver{table: c.DNS}
			got, err := btd.DetectWith(btd.Options{
				PublicCloud: c.Options.PublicCloud, Active: c.Options.Active,
				MinConfidence: c.Options.MinConfidence, Environment: env,
				Transport: tr.do, Resolver: res.resolve,
			})
			if err != nil {
				t.Fatal(err)
			}
			exp := c.Expect
			mode := exp.Mode
			if mode == "" {
				mode = "passive"
				if c.Options.Active {
					mode = "active"
				}
			}
			if mode == "passive" && (len(tr.calls) > 0 || len(res.calls) > 0) {
				t.Errorf("no probe may be sent unless mode is active: %v %v", tr.calls, res.calls)
			}
			if !c.Options.PublicCloud {
				for _, call := range tr.calls {
					if strings.Contains(call, "169.254.169.254") || strings.Contains(call, "100.100.100.200") {
						t.Errorf("cloud probes need PublicCloud: %s", call)
					}
				}
			}
			ids := []string{}
			byID := map[string]btd.Match{}
			for _, m := range got.Matches {
				ids = append(ids, m.RuleID)
				byID[m.RuleID] = m
			}
			if exp.RuleIDs == nil {
				exp.RuleIDs = []string{}
			}
			if !reflect.DeepEqual(ids, exp.RuleIDs) {
				t.Errorf("rule ids = %v, want %v", ids, exp.RuleIDs)
			}
			wantCompany := ""
			if exp.Company != nil {
				wantCompany = *exp.Company
			}
			if got.Company != wantCompany {
				t.Errorf("company = %q, want %q", got.Company, wantCompany)
			}
			if got.IsPublicCloud != exp.IsPublicCloud {
				t.Errorf("is_public_cloud = %v, want %v", got.IsPublicCloud, exp.IsPublicCloud)
			}
			if got.IsBigTech != (exp.Company != nil) {
				t.Errorf("is_big_tech = %v", got.IsBigTech)
			}
			for id, ev := range exp.Evidence {
				if byID[id].Evidence != ev {
					t.Errorf("evidence[%s] = %q, want %q", id, byID[id].Evidence, ev)
				}
			}
			if got.Mode != mode {
				t.Errorf("mode = %q, want %q", got.Mode, mode)
			}
		})
	}
}
