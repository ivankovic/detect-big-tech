package bigtechdetector_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	btd "github.com/OWNER/detect-big-tech/go"
)

func TestSimplestUsage(t *testing.T) {
	where := btd.Detect()
	_ = where.String()
	if where.Mode != "passive" {
		t.Errorf("mode = %q", where.Mode)
	}
}

func TestResultShape(t *testing.T) {
	env := &btd.FakeEnvironment{Env: map[string]string{"CODESPACES": "true"},
		Files: map[string]string{"/etc/krb5.conf": "[libdefaults]\ndefault_realm = CORP.MICROSOFT.COM\n"}}
	r, err := btd.DetectWith(btd.Options{Environment: env, PublicCloud: true})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsBigTech || r.Company != "microsoft" || !r.IsPublicCloud || r.String() != "microsoft (public cloud)" {
		t.Fatalf("got %+v", r)
	}
	if !strings.HasPrefix(r.Matches[0].CompanyName(), "Microsoft") || !strings.HasPrefix(r.Matches[0].References[0], "https://") {
		t.Errorf("match = %+v", r.Matches[0])
	}
	m := r.Matches[0]
	if m.RuleID == "" || m.Kind != "cloud" || m.Platform != "github" || m.Confidence != btd.High || m.Evidence == "" {
		t.Errorf("match = %+v", m)
	}
	if r.Mode != "passive" || r.Matches[1].Kind != "corporate" {
		t.Errorf("got %+v", r)
	}
}

func TestPublicCloudDefaultsToFalse(t *testing.T) {
	env := &btd.FakeEnvironment{Env: map[string]string{"CODESPACES": "true"},
		Files: map[string]string{"/etc/krb5.conf": "[libdefaults]\ndefault_realm = CORP.MICROSOFT.COM\n"}}
	r, _ := btd.DetectWith(btd.Options{Environment: env})
	if r.Company != "microsoft" || r.IsPublicCloud || r.String() != "microsoft" || r.Matches[0].Kind != "corporate" {
		t.Errorf("got %+v", r)
	}
	r, _ = btd.DetectWith(btd.Options{Environment: &btd.FakeEnvironment{Env: map[string]string{"CODESPACES": "true"}}})
	if r.IsBigTech {
		t.Error("public cloud counted without PublicCloud")
	}
}

func TestNotBigTech(t *testing.T) {
	r, _ := btd.DetectWith(btd.Options{Environment: &btd.FakeEnvironment{}})
	if r.IsBigTech || r.Company != "" || r.IsPublicCloud || len(r.Matches) != 0 || r.Mode != "passive" {
		t.Errorf("got %+v", r)
	}
	if r.String() != "not big tech" {
		t.Errorf("String() = %q", r)
	}
}

func TestInvalidConfidence(t *testing.T) {
	if _, err := btd.DetectWith(btd.Options{MinConfidence: "certain"}); err == nil {
		t.Error("invalid MinConfidence accepted")
	}
}

func TestEvidenceNeverContainsRawValues(t *testing.T) {
	env := &btd.FakeEnvironment{
		Env:   map[string]string{"HOME": "/home/u", "AWS_LAMBDA_FUNCTION_NAME": "secret-function-name"},
		Files: map[string]string{"/home/u/.gitconfig": "[user]\nemail = secret.person@google.com\n"},
		Host:  "secret-box.corp.google.com",
	}
	r, _ := btd.DetectWith(btd.Options{Environment: env, PublicCloud: true, MinConfidence: btd.Low})
	raw := fmt.Sprintf("%+v", r)
	if len(r.Matches) < 3 {
		t.Fatalf("expected lambda, hostname and git matches: %s", raw)
	}
	for _, secret := range []string{"secret", "/home/u"} {
		if strings.Contains(raw, secret) {
			t.Errorf("raw value %q leaked: %s", secret, raw)
		}
	}
}

func TestGitConfigNotOpenedAtDefaultConfidence(t *testing.T) {
	env := &btd.FakeEnvironment{Env: map[string]string{"HOME": "/home/u"}}
	btd.DetectWith(btd.Options{Environment: env})
	for _, p := range env.Reads {
		if strings.Contains(p, "git") {
			t.Errorf("read %s at default confidence", p)
		}
	}
	allowed := map[string]bool{"/etc/resolv.conf": true, "/etc/krb5.conf": true}
	for _, r := range btd.Rules() {
		for _, c := range r.When {
			if strings.HasPrefix(c.Source, "file:") {
				allowed[strings.TrimPrefix(c.Source, "file:")] = true
			}
		}
	}
	for _, p := range env.Reads {
		if !allowed[p] {
			t.Errorf("read undocumented path %s", p)
		}
	}
}

func TestActiveWithoutPublicCloudProbesOnlyCorporateEndpoints(t *testing.T) {
	var mu sync.Mutex
	var urls, names []string
	btd.DetectWith(btd.Options{Active: true, Environment: &btd.FakeEnvironment{}, Timeout: 100 * time.Millisecond,
		Transport: func(m, u string, _ map[string]string, _ time.Duration) *btd.Response {
			mu.Lock()
			defer mu.Unlock()
			urls = append(urls, u)
			return nil
		},
		Resolver: func(n string, _ time.Duration) []string {
			mu.Lock()
			defer mu.Unlock()
			names = append(names, n)
			return nil
		}})
	mu.Lock()
	defer mu.Unlock()
	if len(urls) == 0 {
		t.Fatal("no corporate probe sent")
	}
	for _, u := range urls {
		if !strings.HasPrefix(u, "https://") {
			t.Errorf("non-HTTPS corporate probe %s", u)
		}
	}
	joined := strings.Join(names, " ")
	if !strings.Contains(joined, "kcprr.ant.dev") || !strings.Contains(joined, "bigtechdetector-control.ant.dev") {
		t.Errorf("lookups = %v", names)
	}
}

func TestRulesAndCompanies(t *testing.T) {
	rules, companies := btd.Rules(), btd.Companies()
	if len(rules) < 100 || len(companies) < 20 {
		t.Fatalf("%d rules, %d companies", len(rules), len(companies))
	}
	for _, r := range rules {
		if _, ok := companies[r.Company]; !ok || len(r.References) == 0 {
			t.Errorf("rule %s: company %q, %d references", r.ID, r.Company, len(r.References))
		}
		if r.HTTP != nil && r.HTTP.Method != "GET" {
			t.Errorf("rule %s probes with %s", r.ID, r.HTTP.Method)
		}
	}
	rules[0].ID = "mutated"
	if btd.Rules()[0].ID == "mutated" {
		t.Error("Rules() exposes the internal table")
	}
}

func TestPassiveIsFast(t *testing.T) {
	env := &btd.FakeEnvironment{Env: map[string]string{"PATH": "/usr/bin:/bin"}}
	res := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			btd.DetectWith(btd.Options{Environment: env, PublicCloud: true})
		}
	})
	if per := time.Duration(res.NsPerOp()); per > time.Millisecond {
		t.Errorf("passive detection takes %v", per)
	}
}

func BenchmarkDetect(b *testing.B) {
	for i := 0; i < b.N; i++ {
		btd.Detect()
	}
}

func ExampleDetect() {
	where := btd.Detect()
	if where.IsBigTech {
		fmt.Println(where.Company)
	}
}

func ExampleDetectWith() {
	lambda := &btd.FakeEnvironment{Env: map[string]string{"AWS_LAMBDA_FUNCTION_NAME": "my-fn"}}
	where, _ := btd.DetectWith(btd.Options{Environment: lambda, PublicCloud: true})
	fmt.Println(where.Company, where.IsPublicCloud)
	// Output: amazon true
}
