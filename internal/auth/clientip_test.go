package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func req(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func TestClientIP(t *testing.T) {
	if err := SetTrustedProxies(nil); err != nil { // default: loopback only
		t.Fatal(err)
	}
	cases := []struct {
		name string
		r    *http.Request
		want string
	}{
		{"direct caller: forwarded header is ignored", req("198.51.100.7:4000", "1.2.3.4"), "198.51.100.7"},
		{"direct caller, no header", req("198.51.100.7:4000"), "198.51.100.7"},
		{"via loopback proxy: its single entry", req("127.0.0.1:5555", "203.0.113.9"), "203.0.113.9"},
		{"spoofed prefix is ignored, proxy-appended entry wins", req("127.0.0.1:5555", "1.2.3.4, 5.6.7.8, 203.0.113.9"), "203.0.113.9"},
		{"spoof split over two header lines", req("127.0.0.1:5555", "1.2.3.4", "203.0.113.9"), "203.0.113.9"},
		{"trusted hop on the right is skipped", req("127.0.0.1:5555", "203.0.113.9, 127.0.0.1"), "203.0.113.9"},
		{"loopback proxy, no header: bucket is the proxy itself", req("127.0.0.1:5555"), "127.0.0.1"},
		{"loopback proxy, garbage header", req("127.0.0.1:5555", "not-an-ip, , ???"), "127.0.0.1"},
		{"ipv6 loopback proxy", req("[::1]:5555", "2001:db8::5"), "2001:db8::5"},
		{"remote without port", req("198.51.100.7", "1.2.3.4"), "198.51.100.7"},
	}
	for _, c := range cases {
		if got := clientIP(c.r); got != c.want {
			t.Errorf("%s: clientIP = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSetTrustedProxies(t *testing.T) {
	t.Cleanup(func() { _ = SetTrustedProxies(nil) })

	if err := SetTrustedProxies([]string{"10.0.0.0/8", "192.0.2.7"}); err != nil {
		t.Fatal(err)
	}
	// 10.x is now a trusted proxy, loopback no longer is.
	if got := clientIP(req("10.1.2.3:80", "203.0.113.9")); got != "203.0.113.9" {
		t.Errorf("custom proxy: got %q", got)
	}
	if got := clientIP(req("192.0.2.7:80", "203.0.113.9")); got != "203.0.113.9" {
		t.Errorf("single-IP proxy: got %q", got)
	}
	if got := clientIP(req("127.0.0.1:80", "203.0.113.9")); got != "127.0.0.1" {
		t.Errorf("loopback must not be trusted once replaced: got %q", got)
	}

	for _, bad := range []string{"not-an-ip", "10.0.0.0/99"} {
		if err := SetTrustedProxies([]string{bad}); err == nil {
			t.Errorf("SetTrustedProxies(%q) should fail", bad)
		}
	}
}

// The attack this fixes: through the public URL a caller rotates X-Forwarded-For to get a
// fresh rate-limit bucket on every request.
func TestRateLimiterCannotBeBypassedWithSpoofedForwardedFor(t *testing.T) {
	if err := SetTrustedProxies(nil); err != nil {
		t.Fatal(err)
	}
	limiter := NewRateLimiter(2, time.Minute)
	h := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	do := func(spoof string) int {
		// what a proxy on loopback forwards: the caller's spoofed value, then the real address it appended
		r := req("127.0.0.1:5555", spoof+", 203.0.113.9")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}

	got := []int{do("1.1.1.1"), do("2.2.2.2"), do("3.3.3.3"), do("4.4.4.4")}
	want := []int{204, 204, 429, 429}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("request %d: status %d, want %d (all: %v) - a spoofed header gave a fresh bucket", i+1, got[i], want[i], got)
		}
	}

	// a different real client is, of course, a different bucket
	r := req("127.0.0.1:5555", "9.9.9.9, 203.0.113.10")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a different real client must not be limited, got %d", rec.Code)
	}
}
