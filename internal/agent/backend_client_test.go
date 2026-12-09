package agent

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Requests to a backend share one connection pool: a transport per request
// left one idle connection open for each, until the host ran out of ports.
func TestBackendClientReusesConnections(t *testing.T) {
	var opened atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	a := NewAgent("test", "", nil, nil)
	defer a.Stop()
	for i := 0; i < 5; i++ {
		resp, err := a.backendClient().Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := opened.Load(); n != 1 {
		t.Errorf("5 requests opened %d connections, want 1", n)
	}
}

func TestBackendClientDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.RedirectHandler("/elsewhere", http.StatusFound))
	defer srv.Close()
	a := NewAgent("test", "", nil, nil)
	defer a.Stop()
	resp, err := a.backendClient().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want the 302 itself", resp.StatusCode)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLogHeaderValue(t *testing.T) {
	for _, tc := range []struct{ key, value, want string }{
		{"Authorization", "Bearer secret", "[redacted]"},
		{"authorization", "Bearer secret", "[redacted]"},
		{"Proxy-Authorization", "Basic x", "[redacted]"},
		{"Cookie", "session=abc", "[redacted]"},
		{"Set-Cookie", "session=abc", "[redacted]"},
		{"X-Api-Key", "k", "[redacted]"},
		{"Accept", "text/html", "text/html"},
	} {
		if got := logHeaderValue(tc.key, tc.value); got != tc.want {
			t.Errorf("logHeaderValue(%q) = %q, want %q", tc.key, got, tc.want)
		}
	}
}

func TestRedactRawHeaders(t *testing.T) {
	raw := "GET /ws HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer secret\r\ncookie: session=abc\r\nUpgrade: websocket\r\n\r\n"
	got := redactRawHeaders(raw)
	for _, leaked := range []string{"secret", "session=abc"} {
		if strings.Contains(got, leaked) {
			t.Errorf("%q is still in the log line: %q", leaked, got)
		}
	}
	for _, kept := range []string{"GET /ws HTTP/1.1", "Host: app.example.com", "Upgrade: websocket", "Authorization: [redacted]", "cookie: [redacted]"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q is missing from the log line: %q", kept, got)
		}
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nSet-Cookie: sid=xyz; Path=/\r\n\r\n"
	if got := redactRawHeaders(resp); strings.Contains(got, "sid=xyz") || !strings.Contains(got, "101 Switching Protocols") {
		t.Errorf("response: %q", got)
	}
}
