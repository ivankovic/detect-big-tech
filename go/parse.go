package bigtechdetector

import "strings"

// Whitespace is ASCII only (docs/spec.md §3), so every language agrees.
const (
	asciiSpace = " \t\n\r\v\f"
	trimSet    = asciiSpace + "\x00"
)

func isASCIISpace(r rune) bool { return strings.ContainsRune(asciiSpace, r) }

// asciiLower lowercases A-Z only: never Unicode case folding, which differs between languages.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

func normDomain(s string) string {
	return strings.TrimSuffix(asciiLower(strings.Trim(s, trimSet)), ".")
}

func lines(text string) []string {
	out := strings.Split(text, "\n")
	for i, l := range out {
		out[i] = strings.Trim(l, asciiSpace)
	}
	return out
}

func isComment(line string) bool { return strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") }

func parseResolvConf(text string) []string {
	var out []string
	for _, line := range lines(text) {
		if line == "" || isComment(line) {
			continue
		}
		tokens := strings.FieldsFunc(line, isASCIISpace)
		if len(tokens) == 0 || (tokens[0] != "search" && tokens[0] != "domain") {
			continue
		}
		for _, t := range tokens[1:] {
			if d := normDomain(t); d != "" {
				out = append(out, d)
			}
		}
	}
	return out
}

func parseKrb5DefaultRealm(text string) (string, bool) {
	section, haveSection := "", false
	for _, line := range lines(text) {
		if line == "" || isComment(line) {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && len(line) >= 2 {
			section, haveSection = strings.Trim(line[1:len(line)-1], asciiSpace), true
			continue
		}
		if !haveSection || section != "libdefaults" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.Trim(key, asciiSpace) != "default_realm" {
			continue
		}
		if value = strings.Trim(value, asciiSpace); value != "" {
			return value, true // krb5 uses the first definition
		}
	}
	return "", false
}

func parseGitUserEmail(text string) (string, bool) {
	section, email, found := "", "", false
	for _, line := range lines(text) {
		if line == "" || isComment(line) {
			continue
		}
		if strings.HasPrefix(line, "[") {
			end := strings.Index(line, "]")
			if end < 0 {
				section = ""
				continue
			}
			header := strings.Trim(line[1:end], asciiSpace)
			// [user] or [user "sub"]: only the plain [user] section holds user.email.
			if strings.ContainsAny(header, "\" ") {
				section = ""
			} else {
				section = asciiLower(header)
			}
			line = strings.Trim(line[end+1:], asciiSpace)
			if line == "" || isComment(line) {
				continue
			}
		}
		if section != "user" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || asciiLower(strings.Trim(key, asciiSpace)) != "email" {
			continue
		}
		value = strings.Trim(value, asciiSpace)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		email, found = strings.Trim(value, asciiSpace), true // later definitions override earlier ones
	}
	return email, found
}

func emailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return ""
	}
	return normDomain(email[at+1:])
}
