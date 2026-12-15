package faulttest

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CapturedRequest records a request received by RedirectSink for deterministic leak assertions.
type CapturedRequest struct {
	Method   string
	Path     string
	RawQuery string
	Host     string
	Headers  http.Header
	Body     string
}

// RedirectSink is an offline loopback HTTP server used as the distinct-host destination
// for cross-host 302 redirect fault injection.
type RedirectSink struct {
	server *httptest.Server
	url    string

	mu       sync.Mutex
	requests []CapturedRequest
}

// NewRedirectSink starts an isolated loopback redirect target server on a distinct port
// (and distinct hostname "localhost" when loopback-reachable) so cross-host redirect checks
// and header-leak assertions run 100% offline.
func NewRedirectSink() *RedirectSink {
	sink := &RedirectSink{}
	sink.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		_ = r.Body.Close()
		hdrCopy := make(http.Header, len(r.Header))
		for k, vals := range r.Header {
			cp := make([]string, len(vals))
			copy(cp, vals)
			hdrCopy[k] = cp
		}
		sink.mu.Lock()
		sink.requests = append(sink.requests, CapturedRequest{
			Method:   r.Method,
			Path:     r.URL.Path,
			RawQuery: r.URL.RawQuery,
			Host:     r.Host,
			Headers:  hdrCopy,
			Body:     string(bodyBytes),
		})
		sink.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"redirect_sink":true}`+"\n")
	}))

	sink.url = sink.server.URL
	if addr, ok := sink.server.Listener.Addr().(*net.TCPAddr); ok {
		localhostAddr := fmt.Sprintf("localhost:%d", addr.Port)
		if c, err := net.DialTimeout("tcp", localhostAddr, 100*time.Millisecond); err == nil {
			_ = c.Close()
			sink.url = "http://" + localhostAddr
		}
	}
	return sink
}

// URL returns the base URL of the cross-host loopback redirect sink.
func (s *RedirectSink) URL() string {
	if s == nil {
		return ""
	}
	return s.url
}

// Requests returns a copy of all requests received by the redirect sink.
func (s *RedirectSink) Requests() []CapturedRequest {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CapturedRequest, len(s.requests))
	copy(out, s.requests)
	return out
}

// RequestCount returns the number of requests that followed a redirect into this sink.
func (s *RedirectSink) RequestCount() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

// HeaderLeaked reports whether any request reaching the redirect sink carried a non-empty
// header with the given canonical name (e.g. "Authorization", "Cookie", "X-Api-Key").
func (s *RedirectSink) HeaderLeaked(name string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, req := range s.requests {
		if req.Headers.Get(name) != "" {
			return true
		}
	}
	return false
}

// Reset clears captured requests on the redirect sink.
func (s *RedirectSink) Reset() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

// Close shuts down the redirect sink HTTP server.
func (s *RedirectSink) Close() {
	if s == nil || s.server == nil {
		return
	}
	s.server.Close()
}

// HTTPOption customizes HTTPServer or WrapTransport behavior.
type HTTPOption func(*httpConfig)

type httpConfig struct {
	redirectTarget string
	redirectStatus int
	bodyPrefix     []byte
}

// WithRedirectTarget overrides the Location base URL used for http_redirect faults.
func WithRedirectTarget(targetURL string) HTTPOption {
	return func(cfg *httpConfig) {
		cfg.redirectTarget = strings.TrimSpace(targetURL)
	}
}

// WithRedirectStatus overrides the HTTP redirect status code (default 302 Found).
func WithRedirectStatus(code int) HTTPOption {
	return func(cfg *httpConfig) {
		if code >= 300 && code <= 399 {
			cfg.redirectStatus = code
		}
	}
}

// WithBodyDropPrefix customizes the partial response bytes written before mid-body drop/reset.
func WithBodyDropPrefix(prefix []byte) HTTPOption {
	return func(cfg *httpConfig) {
		cfg.bodyPrefix = append([]byte(nil), prefix...)
	}
}

// HTTPServer is a loopback httptest.Server wrapped with deterministic fault injection
// for HTTP timeout/hang, cross-host 302 redirect (with header-leak sink), and real TCP
// mid-body drop/reset.
type HTTPServer struct {
	ctrl     *Controller
	cfg      httpConfig
	fallback http.Handler
	server   *httptest.Server
	sink     *RedirectSink

	closeOnce sync.Once
	closeCh   chan struct{}
}

// NewHTTPServer starts a loopback HTTP test server wired to ctrl and fallback.
// When no HTTP fault matches an incoming request, fallback serves it normally.
func NewHTTPServer(ctrl *Controller, fallback http.Handler, opts ...HTTPOption) *HTTPServer {
	return newHTTPServer(ctrl, fallback, false, opts...)
}

// NewTLSHTTPServer starts a loopback HTTPS test server (wrapping httptest.NewTLSServer)
// wired to ctrl, fallback, and an HTTP RedirectSink for 1-line HTTPS->HTTP downgrade and
// pinned-CA redirect testing. Use Client(), Certificate(), or CertPool() to configure
// TLS clients trusting the server's ephemeral certificate.
func NewTLSHTTPServer(ctrl *Controller, fallback http.Handler, opts ...HTTPOption) *HTTPServer {
	return newHTTPServer(ctrl, fallback, true, opts...)
}

func newHTTPServer(ctrl *Controller, fallback http.Handler, useTLS bool, opts ...HTTPOption) *HTTPServer {
	if ctrl == nil {
		ctrl = NewController()
	}
	if fallback == nil {
		fallback = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
		})
	}
	cfg := httpConfig{
		redirectStatus: http.StatusFound,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	s := &HTTPServer{
		ctrl:     ctrl,
		cfg:      cfg,
		fallback: fallback,
		sink:     NewRedirectSink(),
		closeCh:  make(chan struct{}),
	}
	if useTLS {
		s.server = httptest.NewTLSServer(http.HandlerFunc(s.serveHTTP))
	} else {
		s.server = httptest.NewServer(http.HandlerFunc(s.serveHTTP))
	}
	return s
}

// URL returns the main loopback HTTP(S) server base URL.
func (s *HTTPServer) URL() string {
	return s.server.URL
}

// Client returns a distinct *http.Client configured to talk to this server (trusting
// the server's ephemeral TLS certificate when started with NewTLSHTTPServer). Each call
// clones the underlying client and *http.Transport so callers can safely customize
// CheckRedirect or Timeout without affecting other callers.
func (s *HTTPServer) Client() *http.Client {
	if s == nil || s.server == nil {
		return &http.Client{}
	}
	base := s.server.Client()
	cp := *base
	if tr, ok := base.Transport.(*http.Transport); ok && tr != nil {
		cp.Transport = tr.Clone()
	}
	return &cp
}

// Certificate returns the ephemeral TLS certificate of the server, or nil for plain HTTP servers.
func (s *HTTPServer) Certificate() *x509.Certificate {
	if s == nil || s.server == nil {
		return nil
	}
	return s.server.Certificate()
}

// CertPool returns an *x509.CertPool containing the server's TLS certificate for
// pinned-CA client configuration, or nil for plain HTTP servers.
func (s *HTTPServer) CertPool() *x509.CertPool {
	cert := s.Certificate()
	if cert == nil {
		return nil
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

// RedirectURL returns the cross-host redirect target base URL.
func (s *HTTPServer) RedirectURL() string {
	if s.cfg.redirectTarget != "" {
		return s.cfg.redirectTarget
	}
	return s.sink.URL()
}

// RedirectSink returns the local cross-host redirect sink capturing leaked redirect requests.
func (s *HTTPServer) RedirectSink() *RedirectSink {
	return s.sink
}

// Close releases any blocked timeout handlers and shuts down both the main server and redirect sink.
func (s *HTTPServer) Close() {
	s.closeOnce.Do(func() {
		close(s.closeCh)
	})
	if s.server != nil {
		s.server.Close()
	}
	if s.sink != nil {
		s.sink.Close()
	}
}

func httpMethodMatches(spec ArmedSpec, reqMethod string) bool {
	want := strings.TrimSpace(spec.Args["method"])
	if want == "" || want == "*" {
		return true
	}
	got := strings.TrimSpace(reqMethod)
	if got == "" {
		got = http.MethodGet
	}
	return strings.EqualFold(want, got)
}

type underlyingNetConner interface {
	NetConn() net.Conn
}

func setZeroLinger(conn net.Conn) {
	if conn == nil {
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
		return
	}
	if nc, ok := conn.(underlyingNetConner); ok {
		if tc, ok := nc.NetConn().(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	}
}

func (s *HTTPServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	matchMethod := func(sp ArmedSpec) bool {
		return httpMethodMatches(sp, r.Method)
	}

	if spec, ok := s.ctrl.consumeMatching(KindHTTPRedirect, path, matchMethod); ok {
		status := s.cfg.redirectStatus
		if raw := strings.TrimSpace(spec.Args["status"]); raw != "" {
			if code, err := strconv.Atoi(raw); err == nil && code >= 300 && code <= 399 {
				status = code
			}
		}
		targetBase := strings.TrimSpace(spec.Value)
		if targetBase == "" {
			targetBase = s.RedirectURL()
		}
		loc := targetBase
		if !strings.Contains(strings.TrimPrefix(strings.TrimPrefix(targetBase, "http://"), "https://"), "/") {
			loc = strings.TrimRight(targetBase, "/") + r.URL.RequestURI()
		}
		s.ctrl.RecordTriggered(KindHTTPRedirect, path, fmt.Sprintf("injected HTTP %d cross-host redirect to %s", status, loc))
		w.Header().Set("Location", loc)
		w.WriteHeader(status)
		return
	}

	if spec, ok := s.ctrl.consumeMatching(KindHTTPBodyDrop, path, matchMethod); ok {
		prefixLen := spec.Bytes
		if prefixLen <= 0 {
			if len(s.cfg.bodyPrefix) > 0 {
				prefixLen = len(s.cfg.bodyPrefix)
			} else {
				prefixLen = 16
			}
		}
		prefix := buildPartialBodyPrefix(s.cfg.bodyPrefix, prefixLen)
		declaredLen := len(prefix) + 4096
		s.ctrl.RecordTriggered(KindHTTPBodyDrop, path, fmt.Sprintf("injected mid-body TCP reset after %d/%d bytes", len(prefix), declaredLen))

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(declaredLen))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(prefix)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			conn, bufrw, err := hj.Hijack()
			if err == nil {
				if bufrw != nil {
					_ = bufrw.Flush()
				}
				setZeroLinger(conn)
				_ = conn.Close()
				return
			}
		}
		return
	}

	if spec, ok := s.ctrl.consumeMatching(KindHTTPTimeout, path, matchMethod); ok {
		waitDur := time.Duration(spec.TimeoutMS) * time.Millisecond
		s.ctrl.RecordTriggered(KindHTTPTimeout, path, fmt.Sprintf("injected HTTP timeout/stall (%dms)", spec.TimeoutMS))
		if waitDur <= 0 || strings.EqualFold(spec.Args["mode"], "hang") {
			select {
			case <-r.Context().Done():
			case <-s.closeCh:
			}
			return
		}
		timer := time.NewTimer(waitDur)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-s.closeCh:
			return
		case <-timer.C:
			w.WriteHeader(http.StatusGatewayTimeout)
			_, _ = io.WriteString(w, `{"error":"injected timeout"}`+"\n")
			return
		}
	}

	s.fallback.ServeHTTP(w, r)
}

func buildPartialBodyPrefix(custom []byte, n int) []byte {
	if n <= 0 {
		return nil
	}
	if len(custom) >= n {
		return append([]byte(nil), custom[:n]...)
	}
	seed := custom
	if len(seed) == 0 {
		seed = []byte(`{"partial":"truncated-payload-`)
	}
	out := make([]byte, 0, n)
	for len(out) < n {
		rem := n - len(out)
		if rem >= len(seed) {
			out = append(out, seed...)
		} else {
			out = append(out, seed[:rem]...)
		}
	}
	return out
}

// WrapTransport decorates an http.RoundTripper with in-process HTTP timeout, cross-host
// 302 redirect, and mid-body drop fault injection driven by ctrl.
func WrapTransport(base http.RoundTripper, ctrl *Controller, opts ...HTTPOption) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if ctrl == nil {
		ctrl = NewController()
	}
	cfg := httpConfig{
		redirectStatus: http.StatusFound,
		redirectTarget: "http://redirect.invalid",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &faultRoundTripper{
		base: base,
		ctrl: ctrl,
		cfg:  cfg,
	}
}

type faultRoundTripper struct {
	base http.RoundTripper
	ctrl *Controller
	cfg  httpConfig
}

func (ft *faultRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	path := ""
	if req.URL != nil {
		path = req.URL.Path
	}
	matchMethod := func(sp ArmedSpec) bool {
		return httpMethodMatches(sp, req.Method)
	}

	if spec, ok := ft.ctrl.consumeMatching(KindHTTPRedirect, path, matchMethod); ok {
		status := ft.cfg.redirectStatus
		if raw := strings.TrimSpace(spec.Args["status"]); raw != "" {
			if code, err := strconv.Atoi(raw); err == nil && code >= 300 && code <= 399 {
				status = code
			}
		}
		target := strings.TrimSpace(spec.Value)
		if target == "" {
			target = ft.cfg.redirectTarget
		}
		if req.URL != nil && !strings.Contains(strings.TrimPrefix(strings.TrimPrefix(target, "http://"), "https://"), "/") {
			target = strings.TrimRight(target, "/") + req.URL.RequestURI()
		}
		ft.ctrl.RecordTriggered(KindHTTPRedirect, path, fmt.Sprintf("transport injected HTTP %d cross-host redirect to %s", status, target))
		hdr := make(http.Header)
		hdr.Set("Location", target)
		return &http.Response{
			StatusCode: status,
			Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     hdr,
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	}

	if spec, ok := ft.ctrl.consumeMatching(KindHTTPBodyDrop, path, matchMethod); ok {
		prefixLen := spec.Bytes
		if prefixLen <= 0 {
			if len(ft.cfg.bodyPrefix) > 0 {
				prefixLen = len(ft.cfg.bodyPrefix)
			} else {
				prefixLen = 16
			}
		}
		prefix := buildPartialBodyPrefix(ft.cfg.bodyPrefix, prefixLen)
		declaredLen := int64(len(prefix) + 4096)
		ft.ctrl.RecordTriggered(KindHTTPBodyDrop, path, fmt.Sprintf("transport injected mid-body drop after %d/%d bytes", len(prefix), declaredLen))
		hdr := make(http.Header)
		hdr.Set("Content-Type", "application/json")
		hdr.Set("Content-Length", strconv.FormatInt(declaredLen, 10))
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        hdr,
			ContentLength: declaredLen,
			Body:          &bodyDropReadCloser{prefix: bytes.NewReader(prefix)},
			Request:       req,
		}, nil
	}

	if spec, ok := ft.ctrl.consumeMatching(KindHTTPTimeout, path, matchMethod); ok {
		ft.ctrl.RecordTriggered(KindHTTPTimeout, path, fmt.Sprintf("transport injected HTTP timeout (%dms)", spec.TimeoutMS))
		waitDur := time.Duration(spec.TimeoutMS) * time.Millisecond
		if waitDur <= 0 {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		timer := time.NewTimer(waitDur)
		defer timer.Stop()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-timer.C:
			return nil, context.DeadlineExceeded
		}
	}

	return ft.base.RoundTrip(req)
}

type bodyDropReadCloser struct {
	prefix *bytes.Reader
	closed atomic.Bool
}

func (b *bodyDropReadCloser) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if b.prefix.Len() > 0 {
		n, _ := b.prefix.Read(p)
		if n > 0 {
			return n, nil
		}
	}
	return 0, io.ErrUnexpectedEOF
}

func (b *bodyDropReadCloser) Close() error {
	b.closed.Store(true)
	return nil
}
