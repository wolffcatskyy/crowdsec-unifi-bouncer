package tracker

import (
	"testing"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/lapi"
)

func TestOutlasts(t *testing.T) {
	now := time.Now()
	short := &Claim{ExpiresAt: now.Add(time.Hour)}
	long := &Claim{ExpiresAt: now.Add(4 * time.Hour)}
	forever := &Claim{}
	if !outlasts(long, short) || outlasts(short, long) {
		t.Fatal("longer expiry must win")
	}
	if !outlasts(forever, long) || outlasts(long, forever) || outlasts(forever, forever) {
		t.Fatal("no expiry must outlast timed claims")
	}
}

func TestDeletionRefreshUsesLongestSurvivor(t *testing.T) {
	for i := 0; i < 40; i++ {
		tr := New(10, ModeCap, nil)
		a := claimDecision(1, "192.0.2.1", "CAPI")
		b := claimDecision(2, "192.0.2.1", "lists")
		b.ParsedDuration = time.Hour
		c := claimDecision(3, "192.0.2.1", "lists")
		c.ParsedDuration = 9 * time.Hour
		tr.ReplaceBaseline([]lapi.Decision{a, b, c}, nil)
		a.ParsedDuration = 0
		kept, deleted := tr.FilterStream(&lapi.DecisionStream{Deleted: []lapi.Decision{a}})
		if len(deleted) != 0 || len(kept) != 1 || kept[0].ID != c.ID {
			t.Fatalf("kept=%+v deleted=%+v", kept, deleted)
		}
	}
}
