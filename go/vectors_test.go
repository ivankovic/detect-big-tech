package bigtechdetector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Shared parser and matcher vectors (spec/parsers.json): every language runs them.

func loadVectors(t *testing.T) map[string][][]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "spec", "parsers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]json.RawMessage
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	out := map[string][][]any{}
	for k, msg := range v {
		if k == "_comment" {
			continue
		}
		var rows [][]any
		if err := json.Unmarshal(msg, &rows); err != nil {
			t.Fatal(k, err)
		}
		out[k] = rows
	}
	return out
}

func opt(s string, ok bool) any {
	if !ok {
		return nil
	}
	return s
}

func TestSharedParserVectors(t *testing.T) {
	v := loadVectors(t)
	for _, row := range v["resolv_conf"] {
		got := []any{}
		for _, d := range parseResolvConf(row[0].(string)) {
			got = append(got, d)
		}
		if !equalJSON(got, row[1]) {
			t.Errorf("parseResolvConf(%q) = %q, want %q", row[0], got, row[1])
		}
	}
	for _, row := range v["krb5_default_realm"] {
		if got := opt(parseKrb5DefaultRealm(row[0].(string))); got != row[1] {
			t.Errorf("parseKrb5DefaultRealm(%q) = %v, want %v", row[0], got, row[1])
		}
	}
	for _, row := range v["git_user_email"] {
		if got := opt(parseGitUserEmail(row[0].(string))); got != row[1] {
			t.Errorf("parseGitUserEmail(%q) = %v, want %v", row[0], got, row[1])
		}
	}
	for _, row := range v["email_domain"] {
		in, _ := row[0].(string)
		d := emailDomain(in)
		if got := opt(d, d != ""); got != row[1] {
			t.Errorf("emailDomain(%q) = %v, want %v", in, got, row[1])
		}
	}
	for _, row := range v["match"] {
		match, ci, value, pattern, want := row[0].(string), row[1].(bool), row[2].(string), row[3].(string), row[4].(bool)
		ci = ci || match == "domain"
		if ci {
			pattern = asciiLower(pattern)
		}
		if got := newMatcher(match, ci)(value, pattern); got != want {
			t.Errorf("%s(ci=%v)(%q, %q) = %v, want %v", match, ci, value, pattern, got, want)
		}
	}
}

func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
