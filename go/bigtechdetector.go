// Package bigtechdetector detects whether code runs on a Big Tech machine: inside one of the
// companies (an employee's workstation, a machine on its network) or, opt-in, on its public
// cloud as a customer.
//
//	where := bigtechdetector.Detect() // passive: no network, no writes
//	if where.IsBigTech {
//		fmt.Println(where.Company) // e.g. "google": this is Google's own machine or network
//	}
//
//	where, err := bigtechdetector.DetectWith(bigtechdetector.Options{PublicCloud: true, Active: true})
//
// Every rule cites the public sources it is based on: see Rules and docs/rules.md. The exact
// semantics, shared by every language implementation, are in docs/spec.md.
package bigtechdetector

import (
	"fmt"
	"time"
)

// Version is the library version.
const Version = "0.1.0"

// Confidence levels, from strongest to weakest. See docs/spec.md §6.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Options configure DetectWith. The zero value is the default: passive, own machines only,
// medium confidence.
type Options struct {
	// PublicCloud also counts running on a Big Tech public cloud as a customer (AWS, Google
	// Cloud, Azure, ...). By default only the companies' own machines and networks count.
	PublicCloud bool
	// Active also sends network probes: DNS lookups of company-internal names and HTTPS
	// requests to company endpoints and, with PublicCloud, plain HTTP to link-local cloud
	// metadata services. A high-confidence passive match skips the probes of its kind
	// (corporate or cloud), which could not change the result.
	Active bool
	// MinConfidence is High, Medium (the default when empty) or Low. Rules below it are not
	// evaluated at all.
	MinConfidence string
	// Timeout is the per-request timeout of active probes (default 1s). The whole active
	// phase is bounded by about twice this.
	Timeout time.Duration
	// Environment overrides where signals are read from, e.g. a *FakeEnvironment in tests.
	Environment Environment
	// Transport overrides the HTTP client used by active probes (tests).
	Transport Transport
	// Resolver overrides the DNS resolver used by active probes (tests).
	Resolver Resolver
}

// Match is one rule that fired.
type Match struct {
	RuleID     string
	Company    string
	Kind       string // "cloud" (customer of the company's cloud) or "corporate" (the company's own machine or network)
	Platform   string // e.g. "aws"; empty if the rule has none
	Service    string // e.g. "lambda"; empty if the rule has none
	Confidence string
	Evidence   string // built from the rule's patterns, never from raw values read from the machine
	References []string
}

// CompanyName is the display name of the match's company.
func (m Match) CompanyName() string { return companies[m.Company].Name }

// Detection is the result of Detect and DetectWith.
type Detection struct {
	// Company is the Big Tech company whose machine this is, or "" if none. A corporate
	// match (the company's own machine or network) outranks a public-cloud match.
	Company string
	// IsPublicCloud is true when running on a Big Tech public cloud as a customer. It is
	// always false unless Options.PublicCloud is set.
	IsPublicCloud bool
	// IsBigTech is true when any rule matched.
	IsBigTech bool
	// Mode is "active" if at least one probe was sent, else "passive".
	Mode string
	// Matches holds every rule that matched, in rule order.
	Matches []Match
}

func (d Detection) String() string {
	switch {
	case !d.IsBigTech:
		return "not big tech"
	case d.IsPublicCloud:
		return d.Company + " (public cloud)"
	default:
		return d.Company
	}
}

// Company describes one of the companies the rules know about.
type Company struct {
	Name     string
	Homepage string
}

type companyEntry struct {
	id string
	Company
}

var companies = func() map[string]Company {
	m := make(map[string]Company, len(companyList))
	for _, e := range companyList {
		m[e.id] = e.Company
	}
	return m
}()

// Companies returns every company the rules know about, keyed by id.
func Companies() map[string]Company {
	out := make(map[string]Company, len(companies))
	for k, v := range companies {
		out[k] = v
	}
	return out
}

// Rule is one detection rule (docs/spec.md §2). Exactly one of When, HTTP and DNS is set.
type Rule struct {
	ID, Company, Kind, Platform, Service, Confidence, Mode, Summary string
	References                                                      []string
	When                                                            []Condition
	HTTP                                                            *HTTPProbe
	DNS                                                             *DNSProbe
}

// Condition is one passive check: a source, a matcher and its patterns.
type Condition struct {
	Source, Match   string
	Values          []string
	CaseInsensitive bool
}

// HTTPProbe is an active HTTP(S) GET and the response it expects.
type HTTPProbe struct {
	Method, URL                          string
	Headers                              map[string]string
	ExpectStatus                         int // 0: any HTTP response over a verified TLS connection
	ExpectHeader                         *Header
	ExpectBodyPrefix, ExpectBodyContains string
}

// Header is a response header a probe expects.
type Header struct{ Name, Value string }

// DNSProbe resolves company-internal names; Control must not resolve.
type DNSProbe struct {
	Names   []string
	Control string
}

// Rules returns every rule in evaluation order. Treat the result as read-only.
func Rules() []Rule { return append([]Rule(nil), rules...) }

// Detect runs passive detection with the default options. It sends no network traffic,
// writes nothing and never fails.
func Detect() Detection {
	d, _ := DetectWith(Options{})
	return d
}

// DetectWith runs detection with the given options. It fails only for an invalid
// MinConfidence; unreadable sources and failed probes are simply non-matches.
func DetectWith(opts Options) (Detection, error) {
	if opts.MinConfidence == "" {
		opts.MinConfidence = Medium
	}
	if _, ok := confidenceRank[opts.MinConfidence]; !ok {
		return Detection{}, fmt.Errorf("bigtechdetector: MinConfidence must be %q, %q or %q, not %q",
			High, Medium, Low, opts.MinConfidence)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = time.Second
	}
	return evaluate(opts), nil
}
