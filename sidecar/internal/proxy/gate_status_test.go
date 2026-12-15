package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/lapi"
)

func TestReconcileGateHoldsEmptyThenAcceptsConfirmed(t *testing.T) {
	var startupCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := lapi.DecisionStream{}
		switch startupCalls.Add(1) {
		case 1:
			for i := 1; i <= 30; i++ {
				s.New = append(s.New, capDecision(i, fmt.Sprintf("192.0.2.%d", i)))
			}
		default:
			// empty snapshot: suspicious after 30
		}
		json.NewEncoder(w).Encode(s)
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.MaxDecisions = 100
	cfg.MaxDecisionsV6 = 100
	h := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }

	if code, s := capPoll(t, h, true); code != 200 || len(s.New) != 30 {
		t.Fatalf("startup code=%d new=%d", code, len(s.New))
	}
	if code, _ := capPoll(t, h, false); code != 200 {
		// delta poll against empty stream is fine; ignore
	}
	// Empty startup is held with 503; desired state is unchanged.
	startupCalls.Store(1)
	if code, _ := capPoll(t, h, true); code != http.StatusServiceUnavailable {
		t.Fatalf("empty startup code=%d, want 503 hold", code)
	}
	if got := len(h.streamTracker.DesiredValues()); got != 30 {
		t.Fatalf("desired after hold=%d, want 30", got)
	}
	// A second consistent empty snapshot after the confirm delay is a
	// genuine all-clear and is accepted.
	now = now.Add(gateConfirmDelay + time.Second)
	if code, s := capPoll(t, h, true); code != 200 || len(s.New) != 0 {
		t.Fatalf("confirmed empty startup code=%d new=%d", code, len(s.New))
	}
	if got := len(h.streamTracker.DesiredValues()); got != 0 {
		t.Fatalf("desired after accept=%d", got)
	}
}

func TestStatusAndWhyEndpoints(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := lapi.DecisionStream{New: []lapi.Decision{capDecision(1, "192.0.2.1")}}
		json.NewEncoder(w).Encode(s)
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.MaxDecisions = 100
	h := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if code, _ := capPoll(t, h, true); code != 200 {
		t.Fatalf("startup code=%d", code)
	}

	req := httptest.NewRequest(http.MethodGet, "/sidecar/status", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"hidden_claims_possible":true`) {
		t.Fatalf("status code=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/sidecar/why?value=192.0.2.1", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `"selected":true`) || !strings.Contains(body, `"state":"unknown"`) {
		t.Fatalf("why code=%d body=%s", rec.Code, body)
	}

	// Non-loopback without a token is refused.
	req = httptest.NewRequest(http.MethodGet, "/sidecar/status", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("remote status code=%d, want 403", rec.Code)
	}
}
