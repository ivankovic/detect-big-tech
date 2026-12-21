package bigtechdetector

import "strings"

var confidenceRank = map[string]int{Low: 0, Medium: 1, High: 2}

type matcher func(value, pattern string) bool

type compiledCondition struct {
	source, match string
	patterns      []string // lowered when matching is case-insensitive
	shown         []string // as written in the rule, for evidence
	test          matcher
}

type compiledRule struct {
	*Rule
	rank int
	when []compiledCondition
}

var compiled = compileRules()

func newMatcher(match string, ci bool) matcher {
	var fn matcher
	switch match {
	case "domain":
		return func(v, p string) bool {
			v = asciiLower(v)
			return v == p || strings.HasSuffix(v, "."+p)
		}
	case "equals":
		fn = func(v, p string) bool { return v == p }
	case "prefix":
		fn = strings.HasPrefix
	case "suffix":
		fn = strings.HasSuffix
	case "contains":
		fn = strings.Contains
	default:
		return nil // "present"
	}
	if ci {
		return func(v, p string) bool { return fn(asciiLower(v), p) }
	}
	return fn
}

func compileRules() []compiledRule {
	out := make([]compiledRule, len(rules))
	for i := range rules {
		r := &rules[i]
		cr := compiledRule{Rule: r, rank: confidenceRank[r.Confidence]}
		for _, c := range r.When {
			ci := c.CaseInsensitive || c.Match == "domain"
			pats := append([]string(nil), c.Values...)
			if ci {
				for j := range pats {
					pats[j] = asciiLower(pats[j])
				}
			}
			cr.when = append(cr.when, compiledCondition{c.Source, c.Match, pats, c.Values, newMatcher(c.Match, ci)})
		}
		out[i] = cr
	}
	return out
}

// sources reads each source at most once per detection (docs/spec.md §3).
type sources struct {
	env   Environment
	cache map[string][]string
}

func (s *sources) home() (string, bool) {
	if h, ok := s.env.Getenv("HOME"); ok && h != "" {
		return h, true
	}
	if h, ok := s.env.Getenv("USERPROFILE"); ok && h != "" {
		return h, true
	}
	return "", false
}

func (s *sources) path(p string) (string, bool) {
	if strings.HasPrefix(p, "~/") {
		home, ok := s.home()
		if !ok {
			return "", false
		}
		return strings.TrimRight(home, "/\\") + p[1:], true
	}
	return p, true
}

func (s *sources) read(p string) (string, bool) {
	if p, ok := s.path(p); ok {
		return s.env.ReadFile(p)
	}
	return "", false
}

func (s *sources) findExecutable(name string) bool {
	pathVar, _ := s.env.Getenv("PATH")
	suffixes := s.env.ExecutableSuffixes()
	for _, d := range strings.Split(pathVar, s.env.PathListSeparator()) {
		absolute := strings.HasPrefix(d, "/") || (len(d) > 2 && d[1] == ':' && (d[2] == '/' || d[2] == '\\'))
		if !absolute {
			continue // empty or relative entries depend on the current directory: never look there
		}
		base := strings.TrimRight(d, "/\\") + "/" + name
		for _, ext := range suffixes {
			if s.env.IsExecutable(base + ext) {
				return true
			}
		}
	}
	return false
}

func one(v string, ok bool) []string {
	if !ok || v == "" {
		return nil
	}
	return []string{v}
}

func (s *sources) get(source string) []string {
	if v, ok := s.cache[source]; ok {
		return v
	}
	var vals []string
	switch {
	case strings.HasPrefix(source, "env:"):
		if v, ok := s.env.Getenv(source[len("env:"):]); ok {
			vals = []string{v}
		}
	case strings.HasPrefix(source, "file:"):
		if v, ok := s.read(source[len("file:"):]); ok {
			vals = []string{strings.Trim(v, trimSet)}
		}
	case strings.HasPrefix(source, "path_exists:"):
		if p, ok := s.path(source[len("path_exists:"):]); ok && s.env.Exists(p) {
			vals = []string{"exists"}
		}
	case strings.HasPrefix(source, "executable:"):
		if s.findExecutable(source[len("executable:"):]) {
			vals = []string{"found"}
		}
	case source == "hostname":
		if v, ok := s.env.Hostname(); ok {
			vals = one(normDomain(v), true)
		}
	case source == "dns_search":
		if v, ok := s.read("/etc/resolv.conf"); ok {
			vals = parseResolvConf(v)
		}
	case source == "krb5_realm":
		if v, ok := s.read("/etc/krb5.conf"); ok {
			vals = one(parseKrb5DefaultRealm(v))
		}
	case source == "git_email_domain":
		first := "~/.config/git/config"
		if xdg, ok := s.env.Getenv("XDG_CONFIG_HOME"); ok && xdg != "" {
			first = strings.TrimRight(xdg, "/") + "/git/config"
		}
		email := ""
		for _, p := range []string{first, "~/.gitconfig"} {
			if text, ok := s.read(p); ok && text != "" {
				if e, found := parseGitUserEmail(text); found && e != "" {
					email = e // a later file overrides an earlier one, as in git
				}
			}
		}
		vals = one(emailDomain(email), true)
	default:
		panic("bigtechdetector: unknown source " + source) // rejected by tools/gen.py
	}
	s.cache[source] = vals
	return vals
}

// evaluate returns the condition's evidence and whether it holds.
func (c *compiledCondition) evaluate(s *sources) (string, bool) {
	values := s.get(c.source)
	if c.match == "present" {
		for _, v := range values {
			if v != "" {
				return c.source + " present", true
			}
		}
		return "", false
	}
	for _, v := range values {
		for i, p := range c.patterns {
			if c.test(v, p) {
				return c.source + " " + c.match + " '" + c.shown[i] + "'", true
			}
		}
	}
	return "", false
}

func (r *compiledRule) toMatch(evidence string) Match {
	return Match{r.ID, r.Company, r.Kind, r.Platform, r.Service, r.Confidence, evidence,
		append([]string(nil), r.References...)}
}

func (r *compiledRule) passiveMatch(s *sources) (Match, bool) {
	parts := make([]string, 0, len(r.when))
	for i := range r.when {
		ev, ok := r.when[i].evaluate(s)
		if !ok {
			return Match{}, false
		}
		parts = append(parts, ev)
	}
	return r.toMatch(strings.Join(parts, " AND ")), true
}

func evaluate(opts Options) Detection {
	env := opts.Environment
	if env == nil {
		env = SystemEnvironment{}
	}
	s := &sources{env: env, cache: map[string][]string{}}
	floor := confidenceRank[opts.MinConfidence]

	// Rules the filters exclude are not evaluated at all (docs/spec.md §6).
	var eligible []*compiledRule
	for i := range compiled {
		r := &compiled[i]
		if r.rank >= floor && (opts.PublicCloud || r.Kind != "cloud") {
			eligible = append(eligible, r)
		}
	}

	// Passive rules first: cheap, local, and they decide which probes are still needed.
	passive := map[string]Match{}
	settled := map[string]bool{}
	for _, r := range eligible {
		if r.Mode != "passive" {
			continue
		}
		if m, ok := r.passiveMatch(s); ok {
			passive[r.ID] = m
			if m.Confidence == High {
				settled[m.Kind] = true // probes of this kind could not change the result
			}
		}
	}

	var evidence map[string]string
	probed := false
	if opts.Active {
		var probes []*compiledRule
		for _, r := range eligible {
			if r.Mode == "active" && !settled[r.Kind] {
				probes = append(probes, r)
			}
		}
		if len(probes) > 0 {
			evidence = runProbes(probes, opts)
			probed = true
		}
	}

	d := Detection{Mode: "passive", Matches: []Match{}}
	if probed {
		d.Mode = "active"
	}
	for _, r := range eligible { // rule order
		if m, ok := passive[r.ID]; ok {
			d.Matches = append(d.Matches, m)
		} else if ev, ok := evidence[r.ID]; ok {
			d.Matches = append(d.Matches, r.toMatch(ev))
		}
	}
	d.Company = bestCompany(d.Matches)
	d.IsBigTech = len(d.Matches) > 0
	for _, m := range d.Matches {
		if m.Kind == "cloud" {
			d.IsPublicCloud = true
		}
	}
	return d
}

// bestCompany: the first corporate match of the highest confidence, else the first such cloud match.
func bestCompany(matches []Match) string {
	for _, kind := range []string{"corporate", "cloud"} {
		best := -1
		for i, m := range matches {
			if m.Kind == kind && (best < 0 || confidenceRank[m.Confidence] > confidenceRank[matches[best].Confidence]) {
				best = i
			}
		}
		if best >= 0 {
			return matches[best].Company
		}
	}
	return ""
}
