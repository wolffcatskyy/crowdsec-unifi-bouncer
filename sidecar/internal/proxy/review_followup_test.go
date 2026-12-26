package proxy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/ipset"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/lapi"
)

func TestUnfilteredDecisionsAfterStreamDoNotReplaceBaseline(t *testing.T) {
	snapshot := []lapi.Decision{capDecision(1, "192.0.2.1"), capDecision(2, "192.0.2.2")}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/decisions/stream" {
			json.NewEncoder(w).Encode(lapi.DecisionStream{New: snapshot})
			return
		}
		json.NewEncoder(w).Encode(snapshot[:1])
	}))
	defer server.Close()
	cfg := testConfig(server.URL)
	cfg.MaxDecisions = 100
	h := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, path := range []string{"/v1/decisions/stream?startup=true", "/v1/decisions"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s code=%d body=%s", path, rec.Code, rec.Body.String())
		}
	}
	if got := len(h.streamTracker.DesiredValues()); got != 2 {
		t.Fatalf("desired=%d, want 2", got)
	}
	if h.lastGoodRawV4 != 2 || h.snapshotSource != "stream_startup" {
		t.Fatalf("gate moved: raw=%d source=%s", h.lastGoodRawV4, h.snapshotSource)
	}
}

func TestFailedReadBackClearsEarlierVerification(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.MaxDecisions = 100
	cfg.ReadBack.IPSetV4 = "crowdsec-blacklists"
	h := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.streamTracker.ReplaceBaseline([]lapi.Decision{capDecision(1, "192.0.2.1")}, nil)
	ok := true
	h.readIPSet = func(ctx context.Context, name string) ipset.Set {
		if !ok {
			return ipset.Set{Name: name, ReadAt: time.Now(), Error: "no ipset"}
		}
		return ipset.Set{Name: name, Members: map[string]struct{}{"192.0.2.1": {}}, ReadAt: time.Now(), Available: true}
	}
	h.runReadBackOnce(context.Background())
	ok = false
	h.runReadBackOnce(context.Background())
	entry, _, _ := h.streamTracker.Lookup("192.0.2.1")
	if entry.VerifiedPresent != nil || !entry.VerifiedAt.IsZero() {
		t.Fatalf("stale verification kept: %+v", entry)
	}
}
