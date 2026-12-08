package bigtechdetector

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxBody = 64 * 1024

// Response is what a Transport returns. Header names are lower-cased.
type Response struct {
	Status  int
	Headers map[string]string
	Body    string
}

// Transport performs one HTTP request and returns nil on any failure (refused, timeout,
// TLS error, malformed response). It must not follow redirects or use a proxy.
type Transport func(method, url string, headers map[string]string, timeout time.Duration) *Response

// Resolver resolves a name and returns its addresses, or nil if it does not resolve.
type Resolver func(name string, timeout time.Duration) []string

// HTTPTransport is the default Transport: no proxy (HTTP_PROXY and friends are ignored),
// no redirects, no keep-alive, no compression, no User-Agent, and HTTPS verified against
// the system trust store.
func HTTPTransport(method, rawURL string, headers map[string]string, timeout time.Duration) *Response {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:              nil, // never a proxy: it would see, and wrongly forward, the probes
			DialContext:        (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives:  true,
			DisableCompression: true,
			ForceAttemptHTTP2:  false,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "") // an empty User-Agent is not sent at all
	req.Header.Set("Accept-Encoding", "identity")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil
	}
	hdrs := make(map[string]string, len(resp.Header))
	for k, vs := range resp.Header {
		if len(vs) > 0 {
			hdrs[strings.ToLower(k)] = vs[len(vs)-1]
		}
	}
	return &Response{resp.StatusCode, hdrs, strings.ToValidUTF8(string(body), "�")}
}

// DNSResolver is the default Resolver: the system resolver, bounded by the timeout.
func DNSResolver(name string, timeout time.Duration) []string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	return addrs
}

type job struct {
	key string
	fn  func() (string, bool)
}

// parallel runs jobs concurrently and returns the results of those that succeeded by the
// deadline. Late jobs are abandoned; a panicking job is a non-match.
func parallel(jobs []job, deadline time.Time) map[string]string {
	type result struct {
		key, value string
		ok         bool
	}
	ch := make(chan result, len(jobs)) // buffered: late jobs never block
	for _, j := range jobs {
		go func(j job) {
			defer func() {
				if recover() != nil {
					ch <- result{key: j.key}
				}
			}()
			v, ok := j.fn()
			ch <- result{j.key, v, ok}
		}(j)
	}
	out := map[string]string{}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for range jobs {
		select {
		case r := <-ch:
			if r.ok {
				out[r.key] = r.value
			}
		case <-timer.C:
			return out
		}
	}
	return out
}

func runHTTPProbe(p *HTTPProbe, tr Transport, timeout time.Duration) (string, bool) {
	headers := make(map[string]string, len(p.Headers))
	for k, v := range p.Headers {
		headers[k] = v
	}
	r := tr(p.Method, p.URL, headers, timeout)
	if r == nil {
		return "", false
	}
	if p.ExpectStatus != 0 && r.Status != p.ExpectStatus {
		return "", false
	}
	if eh := p.ExpectHeader; eh != nil {
		got, found := "", false
		for k, v := range r.Headers {
			if strings.EqualFold(k, eh.Name) {
				got, found = v, true
			}
		}
		if !found || strings.Trim(got, asciiSpace) != eh.Value {
			return "", false
		}
	}
	if p.ExpectBodyPrefix != "" && !strings.HasPrefix(strings.Trim(r.Body, asciiSpace), p.ExpectBodyPrefix) {
		return "", false
	}
	if p.ExpectBodyContains != "" && !strings.Contains(r.Body, p.ExpectBodyContains) {
		return "", false
	}
	return p.Method + " " + p.URL + " -> " + strconv.Itoa(r.Status), true
}

func runDNSProbe(p *DNSProbe, res Resolver, timeout time.Duration) (string, bool) {
	var jobs []job
	for _, n := range append(append([]string(nil), p.Names...), p.Control) {
		n := n
		jobs = append(jobs, job{n, func() (string, bool) { return "", len(res(n, timeout)) > 0 }})
	}
	resolved := parallel(jobs, time.Now().Add(timeout))
	if _, ok := resolved[p.Control]; ok {
		return "", false // the resolver invents answers (NXDOMAIN hijacking): the probe proves nothing
	}
	for _, n := range p.Names {
		if _, ok := resolved[n]; ok {
			return "DNS " + n + " resolves", true
		}
	}
	return "", false
}

func runProbes(probes []*compiledRule, opts Options) map[string]string {
	tr, res := opts.Transport, opts.Resolver
	if tr == nil {
		tr = HTTPTransport
	}
	if res == nil {
		res = DNSResolver
	}
	// One request per probe; leave room for name resolution before an HTTPS connect.
	deadline := time.Now().Add(2*opts.Timeout + 250*time.Millisecond)
	jobs := make([]job, 0, len(probes))
	for _, r := range probes {
		r := r
		if r.DNS != nil {
			jobs = append(jobs, job{r.ID, func() (string, bool) { return runDNSProbe(r.DNS, res, opts.Timeout) }})
		} else {
			jobs = append(jobs, job{r.ID, func() (string, bool) { return runHTTPProbe(r.HTTP, tr, opts.Timeout) }})
		}
	}
	return parallel(jobs, deadline)
}
