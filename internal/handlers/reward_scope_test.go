package handlers

import (
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestNormalizeAdUnit(t *testing.T) {
	for in, want := range map[string]string{
		"ca-app-pub-6761722362940534/6659533765": "6659533765",
		"6659533765":                             "6659533765",
		"  6659533765 ":                          "6659533765",
		"":                                       "",
	} {
		if got := normalizeAdUnit(in); got != want {
			t.Errorf("normalizeAdUnit(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseSSVTimestampAcceptsSecondsMillisMicros(t *testing.T) {
	want := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for name, raw := range map[string]string{
		"seconds": "1796724000",
		"millis":  "1796724000000",
		"micros":  "1796724000000000",
	} {
		got, ok := parseSSVTimestamp(raw)
		if !ok || !got.Equal(want) {
			t.Errorf("%s: parseSSVTimestamp(%q) = %v, %v; want %v", name, raw, got, ok, want)
		}
	}
	for _, bad := range []string{"", "abc", "-5", "0", "1.5e12"} {
		if _, ok := parseSSVTimestamp(bad); ok {
			t.Errorf("parseSSVTimestamp(%q) should be rejected", bad)
		}
	}
}

func TestCallbackRejection(t *testing.T) {
	t.Setenv("SSV_DEV_SKIP", "")
	t.Setenv("SSV_DEV_Skip", "")
	h := &RewardHandler{allowedAdUnits: map[string]struct{}{"6659533765": {}}}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ms := func(d time.Duration) string { return itoa(now.Add(d).UnixMilli()) }

	cases := []struct {
		name  string
		query string
		want  string
	}{
		{"fresh + our unit", "ad_unit=6659533765&timestamp=" + ms(-time.Minute), ""},
		{"fresh + our unit, 2h old (late delivery)", "ad_unit=6659533765&timestamp=" + ms(-2*time.Hour), ""},
		{"somebody else's ad unit", "ad_unit=1111111111&timestamp=" + ms(-time.Minute), "ad_unit_not_allowed"},
		{"ad_unit missing", "timestamp=" + ms(-time.Minute), "ad_unit_not_allowed"},
		{"replay of a 3 day old callback", "ad_unit=6659533765&timestamp=" + ms(-72*time.Hour), "stale_or_future_timestamp"},
		{"timestamp from the future", "ad_unit=6659533765&timestamp=" + ms(time.Hour), "stale_or_future_timestamp"},
		{"timestamp missing", "ad_unit=6659533765", "missing_or_invalid_timestamp"},
		{"timestamp garbage", "ad_unit=6659533765&timestamp=yesterday", "missing_or_invalid_timestamp"},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.query)
		if got := h.callbackRejection(q, now); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	// Dev skip bypasses the scope checks (local testing without real signed callbacks).
	t.Setenv("SSV_DEV_SKIP", "true")
	q, _ := url.ParseQuery("ad_unit=1111111111")
	if got := h.callbackRejection(q, now); got != "" {
		t.Errorf("dev skip should bypass, got %q", got)
	}
}

func TestEmptyAllowListRejectsEverything(t *testing.T) {
	t.Setenv("SSV_DEV_SKIP", "")
	t.Setenv("SSV_DEV_Skip", "")
	h := NewRewardHandler(nil, nil, nil)
	q, _ := url.ParseQuery("ad_unit=6659533765&timestamp=" + itoa(time.Now().UnixMilli()))
	if got := h.callbackRejection(q, time.Now()); got != "ad_unit_not_allowed" {
		t.Fatalf("fail-closed expected, got %q", got)
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
