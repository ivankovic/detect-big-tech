package bigtechdetector

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPTransportSendsExactlyTheRequest(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(r.Context())
		w.Header().Set("Metadata-Flavor", "Google")
		_, _ = w.Write([]byte("i-0abc\n"))
	}))
	defer srv.Close()
	r := HTTPTransport("GET", srv.URL+"/latest/meta-data/instance-id?x=1", map[string]string{"Metadata-Flavor": "Google"}, 2*time.Second)
	if r == nil || r.Status != 200 || r.Body != "i-0abc\n" || r.Headers["metadata-flavor"] != "Google" {
		t.Fatalf("response = %+v", r)
	}
	if got.Method != "GET" || got.URL.RequestURI() != "/latest/meta-data/instance-id?x=1" {
		t.Errorf("request = %s %s", got.Method, got.URL.RequestURI())
	}
	if got.Header.Get("Metadata-Flavor") != "Google" {
		t.Error("probe header not sent")
	}
	if _, ok := got.Header["User-Agent"]; ok {
		t.Errorf("User-Agent sent: %q", got.Header.Get("User-Agent"))
	}
	if ae := got.Header.Get("Accept-Encoding"); ae != "identity" {
		t.Errorf("Accept-Encoding = %q", ae)
	}
}

func TestHTTPTransportIgnoresProxyEnvironment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"} {
		t.Setenv(k, "http://127.0.0.1:1") // a proxy that refuses everything
	}
	t.Setenv("NO_PROXY", "")
	if r := HTTPTransport("GET", srv.URL+"/", nil, 2*time.Second); r == nil || r.Status != 204 {
		t.Fatalf("a proxy was consulted: %+v", r)
	}
}

func TestHTTPTransportDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			t.Error("redirect followed")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	if r := HTTPTransport("GET", srv.URL+"/", nil, 2*time.Second); r == nil || r.Status != 302 {
		t.Fatalf("response = %+v", r)
	}
}

func TestHTTPTransportCapsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 3*maxBody)))
	}))
	defer srv.Close()
	if r := HTTPTransport("GET", srv.URL+"/", nil, 2*time.Second); r == nil || len(r.Body) != maxBody {
		t.Fatalf("body not capped at %d", maxBody)
	}
}

func TestHTTPTransportFailuresAreNil(t *testing.T) {
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(2 * time.Second) }))
	defer hang.Close()
	start := time.Now()
	if HTTPTransport("GET", hang.URL+"/", nil, 200*time.Millisecond) != nil {
		t.Error("timeout returned a response")
	}
	if time.Since(start) > time.Second {
		t.Error("timeout not applied")
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := "http://" + ln.Addr().String() + "/"
	ln.Close()
	if HTTPTransport("GET", closed, nil, time.Second) != nil {
		t.Error("refused connection returned a response")
	}
	for _, u := range []string{"ftp://127.0.0.1/", "file:///etc/passwd", "http:///nohost", "::bad"} {
		if HTTPTransport("GET", u, nil, time.Second) != nil {
			t.Errorf("%s returned a response", u)
		}
	}
}

func TestHTTPSRejectsUntrustedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached a server with an untrusted certificate")
	}))
	defer srv.Close()
	if r := HTTPTransport("GET", srv.URL+"/", nil, 2*time.Second); r != nil {
		t.Fatalf("self-signed certificate accepted: %+v", r)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	if HTTPTransport("GET", strings.Replace(plain.URL, "http://", "https://", 1)+"/", nil, 2*time.Second) != nil {
		t.Fatal("TLS to a plain-HTTP server succeeded")
	}
}

func TestHTTPProbeExpectations(t *testing.T) {
	resp := &Response{200, map[string]string{"metadata-flavor": " Google "}, "\n i-0abc \n"}
	tr := func(string, string, map[string]string, time.Duration) *Response { return resp }
	base := HTTPProbe{Method: "GET", URL: "http://169.254.169.254/x", ExpectStatus: 200}
	cases := []struct {
		mod  func(p *HTTPProbe)
		want bool
	}{
		{func(p *HTTPProbe) {}, true},
		{func(p *HTTPProbe) { p.ExpectStatus = 404 }, false},
		{func(p *HTTPProbe) { p.ExpectStatus = 0 }, true},
		{func(p *HTTPProbe) { p.ExpectHeader = &Header{"Metadata-Flavor", "Google"} }, true},
		{func(p *HTTPProbe) { p.ExpectHeader = &Header{"metadata-flavor", "google"} }, false},
		{func(p *HTTPProbe) { p.ExpectHeader = &Header{"X-Missing", "Google"} }, false},
		{func(p *HTTPProbe) { p.ExpectBodyPrefix = "i-" }, true},
		{func(p *HTTPProbe) { p.ExpectBodyPrefix = "x-" }, false},
		{func(p *HTTPProbe) { p.ExpectBodyContains = "0abc" }, true},
		{func(p *HTTPProbe) { p.ExpectBodyContains = "0abd" }, false},
	}
	for i, c := range cases {
		p := base
		c.mod(&p)
		ev, ok := runHTTPProbe(&p, tr, time.Second)
		if ok != c.want {
			t.Errorf("case %d: ok = %v", i, ok)
		}
		if ok && ev != "GET http://169.254.169.254/x -> 200" {
			t.Errorf("case %d: evidence %q", i, ev)
		}
	}
	if _, ok := runHTTPProbe(&base, func(string, string, map[string]string, time.Duration) *Response { return nil }, time.Second); ok {
		t.Error("failed request matched")
	}
}

func TestDNSResolverRealLookups(t *testing.T) {
	if DNSResolver("localhost", 2*time.Second) == nil {
		t.Error("localhost does not resolve")
	}
	if DNSResolver("bigtechdetector-test.invalid", 2*time.Second) != nil {
		t.Error(".invalid resolved") // RFC 2606
	}
	if DNSResolver("bad name with spaces..", 2*time.Second) != nil {
		t.Error("malformed name resolved")
	}
}

func TestDNSProbeSemantics(t *testing.T) {
	p := &DNSProbe{Names: []string{"a.corp.example", "b.corp.example"}, Control: "control.corp.example"}
	table := func(names ...string) Resolver {
		return func(n string, _ time.Duration) []string {
			for _, x := range names {
				if x == n {
					return []string{"10.0.0.1"}
				}
			}
			return nil
		}
	}
	if ev, ok := runDNSProbe(p, table("b.corp.example"), time.Second); !ok || ev != "DNS b.corp.example resolves" {
		t.Errorf("got %q %v", ev, ok)
	}
	if ev, _ := runDNSProbe(p, table("a.corp.example", "b.corp.example"), time.Second); ev != "DNS a.corp.example resolves" {
		t.Errorf("first listed name must win: %q", ev)
	}
	if _, ok := runDNSProbe(p, table(), time.Second); ok {
		t.Error("nothing resolves but matched")
	}
	if _, ok := runDNSProbe(p, table("a.corp.example", "control.corp.example"), time.Second); ok {
		t.Error("a hijacking resolver (control resolves) must not match")
	}
}

func TestDeadlineBoundsHungAndPanickingProbes(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	hung := func(string, time.Duration) []string { <-block; return []string{"10.0.0.1"} }
	start := time.Now()
	got := evaluate(Options{Active: true, MinConfidence: Medium, Timeout: 100 * time.Millisecond,
		Environment: &FakeEnvironment{},
		Transport:   func(string, string, map[string]string, time.Duration) *Response { panic("bug in a custom transport") },
		Resolver:    hung})
	if el := time.Since(start); el > time.Second {
		t.Errorf("active phase took %v, want about 2x the timeout", el)
	}
	if got.IsBigTech || got.Mode != "active" {
		t.Errorf("got %+v", got)
	}
}

func TestProbesRunConcurrentlyAndOnlyAsSpecified(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	var inFlight, peak int32
	tr := func(method, url string, _ map[string]string, _ time.Duration) *Response {
		n := atomic.AddInt32(&inFlight, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
				break
			}
		}
		mu.Lock()
		calls = append(calls, method+" "+url)
		mu.Unlock()
		time.Sleep(300 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		return nil
	}
	start := time.Now()
	evaluate(Options{Active: true, PublicCloud: true, MinConfidence: Low, Timeout: time.Second,
		Environment: &FakeEnvironment{}, Transport: tr,
		Resolver: func(string, time.Duration) []string { return nil }})
	want := map[string]bool{}
	for _, r := range rules {
		if r.HTTP != nil {
			want["GET "+r.HTTP.URL] = true
		}
	}
	if len(calls) != len(want) {
		t.Errorf("%d requests, want %d", len(calls), len(want))
	}
	for _, c := range calls {
		if !want[c] {
			t.Errorf("unexpected request %s", c)
		}
	}
	if peak < 2 || time.Since(start) > 900*time.Millisecond {
		t.Errorf("probes not concurrent: peak %d, took %v", peak, time.Since(start))
	}
}
