package auth

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRateLimiterLogsRejectedRequest(t *testing.T) {
	var logs bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previousOutput)

	limiter := NewRateLimiter(1, 2*time.Minute)
	handler := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	for i := 0; i < 2; i++ {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/entitlement/fallback", nil)
		handler.ServeHTTP(recorder, request)
	}

	got := logs.String()
	for _, want := range []string{
		"rate_limit: rejected",
		"method=POST",
		"path=/api/entitlement/fallback",
		"limit=1",
		"window=2m0s",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rate-limit log %q does not contain %q", got, want)
		}
	}
}
