package proxy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/ipset"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/lapi"
)

func TestFilteredDecisionsDoNotReplaceStateOrCache(t *testing.T) {
	all := []lapi.Decision{
		capDecision(1, "192.0.2.1"), capDecision(2, "192.0.2.2"),
		capDecision(3, "192.0.2.3"), capDecision(4, "192.0.2.4"),
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("ip") != "" {
			json.NewEncoder(w).Encode(all[:2])
			return
		}
		json.NewEncoder(w).Encode(all)
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.MaxDecisions = 100
	h := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))

	get := func(path string) []lapi.Decision {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s code=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var out []lapi.Decision
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Filtered first: no tracker state, no gate counts, no cache.
	if got := get("/v1/decisions?ip=192.0.2.1"); len(got) != 2 {
		t.Fatalf("filtered returned %d", len(got))
	}
	if got := len(h.streamTracker.DesiredValues()); got != 0 {
		t.Fatalf("filtered query replaced tracker state: desired=%d", got)
	}
	if h.lastGoodRawV4 != 0 {
		t.Fatalf("filtered query poisoned gate counts: %d", h.lastGoodRawV4)
	}
	// Unfiltered must fetch fresh, not serve the filtered cache.
	if got := get("/v1/decisions"); len(got) != 4 {
		t.Fatalf("unfiltered returned %d, want 4", len(got))
	}
	if got := len(h.streamTracker.DesiredValues()); got != 4 {
		t.Fatalf("desired=%d, want 4", got)
	}
	// Filtered again: state and gate counts unchanged.
	if got := get("/v1/decisions?ip=192.0.2.1"); len(got) != 2 {
		t.Fatalf("filtered returned %d", len(got))
	}
	if got := len(h.streamTracker.DesiredValues()); got != 4 {
		t.Fatalf("filtered query shrank desired to %d", got)
	}
	if h.lastGoodRawV4 != 4 {
		t.Fatalf("gate counts changed by filtered query: %d", h.lastGoodRawV4)
	}
}

func TestReadBackLoopAppliesAndDegrades(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.MaxDecisions = 100
	cfg.ReadBack.IPSetV4 = "crowdsec-blacklists"
	cfg.ReadBack.IPSetV6 = "crowdsec6-blacklists"
	h := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.streamTracker.ReplaceBaseline([]lapi.Decision{capDecision(1, "192.0.2.1")}, nil)

	// Unavailable ipset: verified stays unknown, nothing falsely clears.
	h.readIPSet = func(ctx context.Context, name string) ipset.Set {
		return ipset.Set{Name: name, Members: map[string]struct{}{}, ReadAt: time.Now(), Error: "no ipset"}
	}
	h.runReadBackOnce(context.Background())
	entry, _, _ := h.streamTracker.Lookup("192.0.2.1")
	if entry.VerifiedPresent != nil {
		t.Fatalf("unavailable read-back verified state: %+v", entry)
	}
	if rb, _ := h.readBackStatuses(); rb.Available || rb.Error == "" {
		t.Fatalf("read-back status=%+v", rb)
	}

	// Available ipset containing the desired value: pending clears.
	h.readIPSet = func(ctx context.Context, name string) ipset.Set {
		members := map[string]struct{}{}
		if name == "crowdsec-blacklists" {
			members["192.0.2.1"] = struct{}{}
			members["192.0.2.99"] = struct{}{} // foreign, reported only
		}
		return ipset.Set{Name: name, Members: members, Entries: len(members), ReadAt: time.Now(), Available: true}
	}
	h.runReadBackOnce(context.Background())
	entry, _, _ = h.streamTracker.Lookup("192.0.2.1")
	if entry.Pending || entry.VerifiedPresent == nil || !*entry.VerifiedPresent {
		t.Fatalf("read-back did not verify: %+v", entry)
	}
	if rb, _ := h.readBackStatuses(); !rb.Available || rb.ForeignCount != 1 || rb.MissingCount != 0 {
		t.Fatalf("read-back status=%+v", rb)
	}
}

func TestReadBackLoopStartsWithoutFalseNegativeChecker(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.MaxDecisions = 100
	cfg.Effectiveness.FalseNegativeCheck.Enabled = false
	cfg.ReadBack.Interval = 10 * time.Millisecond
	cfg.ReadBack.IPSetV4 = "crowdsec-blacklists"
	cfg.ReadBack.IPSetV6 = "crowdsec6-blacklists"
	h := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.streamTracker.ReplaceBaseline([]lapi.Decision{capDecision(1, "192.0.2.1")}, nil)
	h.readIPSet = func(ctx context.Context, name string) ipset.Set {
		members := map[string]struct{}{}
		if name == "crowdsec-blacklists" {
			members["192.0.2.1"] = struct{}{}
		}
		return ipset.Set{Name: name, Members: members, Entries: len(members), ReadAt: time.Now(), Available: true}
	}
	h.StartBackgroundChecks(context.Background())
	defer h.StopBackgroundChecks()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entry, _, _ := h.streamTracker.Lookup("192.0.2.1")
		if entry.VerifiedPresent != nil && *entry.VerifiedPresent && !entry.Pending {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("read-back loop did not verify desired entry")
}
