package tracker

import (
	"testing"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/lapi"
)

func claimDecision(id int, value, origin string) lapi.Decision {
	return lapi.Decision{ID: id, Value: value, Origin: origin, Scenario: "test", Type: "ban", Scope: "Ip"}
}

func TestDeletionReleasesOnlyItsClaim(t *testing.T) {
	tr := New(10, ModeCap, testLogger())
	capi := claimDecision(1, "192.0.2.1", "CAPI")
	local := claimDecision(2, "192.0.2.1", "crowdsec")
	kept, deleted := tr.FilterStream(&lapi.DecisionStream{New: []lapi.Decision{capi, local}})
	if len(kept) != 2 || len(deleted) != 0 {
		t.Fatalf("kept=%d deleted=%d", len(kept), len(deleted))
	}
	// Deleting the CAPI claim must not send a downstream deletion while the
	// local claim remains; the survivor is refreshed instead.
	kept, deleted = tr.FilterStream(&lapi.DecisionStream{Deleted: []lapi.Decision{capi}})
	if len(deleted) != 0 {
		t.Fatalf("deletion sent while local claim remains: %+v", deleted)
	}
	if len(kept) != 1 || kept[0].Origin != "crowdsec" {
		t.Fatalf("expected local refresh, kept=%+v", kept)
	}
	entry, _, known := tr.Lookup("192.0.2.1")
	if !known || !entry.Desired || entry.Reason != ReasonLocal || len(entry.Claims) != 1 {
		t.Fatalf("entry=%+v known=%v", entry, known)
	}
	// Deleting the last selected claim sends exactly one deletion, and a
	// duplicate is suppressed.
	_, deleted = tr.FilterStream(&lapi.DecisionStream{Deleted: []lapi.Decision{local}})
	if len(deleted) != 1 {
		t.Fatalf("last-claim deletion not sent: %+v", deleted)
	}
	_, deleted = tr.FilterStream(&lapi.DecisionStream{Deleted: []lapi.Decision{local}})
	if len(deleted) != 0 {
		t.Fatalf("duplicate deletion sent: %+v", deleted)
	}
}

func TestUnknownDeletionHeld(t *testing.T) {
	tr := New(10, ModeCap, testLogger())
	tr.ReplaceBaseline(nil, nil)
	_, deleted := tr.FilterStream(&lapi.DecisionStream{
		Deleted: []lapi.Decision{claimDecision(9, "192.0.2.9", "CAPI")},
	})
	if len(deleted) != 0 {
		t.Fatalf("unknown deletion must be held, got %+v", deleted)
	}
	if m := tr.GetMetrics(); m.Tombstones != 1 || m.Pending != 1 {
		t.Fatalf("metrics=%+v", m)
	}
}

func TestCapacityDropRecordedForWhy(t *testing.T) {
	tr := New(1, ModeCap, testLogger())
	tr.FilterStream(&lapi.DecisionStream{New: []lapi.Decision{claimDecision(1, "192.0.2.1", "CAPI")}})
	kept, _ := tr.FilterStream(&lapi.DecisionStream{New: []lapi.Decision{claimDecision(2, "192.0.2.2", "CAPI")}})
	if len(kept) != 0 {
		t.Fatalf("over-cap decision forwarded: %+v", kept)
	}
	entry, _, known := tr.Lookup("192.0.2.2")
	if !known || entry.Desired || entry.Reason != ReasonCapacity {
		t.Fatalf("entry=%+v known=%v", entry, known)
	}
	// Deleting the selected claim forwards; deleting the dropped claim does not.
	_, deleted := tr.FilterStream(&lapi.DecisionStream{Deleted: []lapi.Decision{claimDecision(2, "192.0.2.2", "CAPI")}})
	if len(deleted) != 0 {
		t.Fatalf("dropped-claim deletion forwarded: %+v", deleted)
	}
}

func TestPendingAgeAndReadBack(t *testing.T) {
	tr := New(10, ModeCap, testLogger())
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	tr.now = func() time.Time { return now }
	tr.FilterStream(&lapi.DecisionStream{New: []lapi.Decision{claimDecision(1, "192.0.2.1", "CAPI")}})
	now = now.Add(90 * time.Second)
	entry, _, _ := tr.Lookup("192.0.2.1")
	if !entry.Pending || entry.PendingAgeSecs < 89 || entry.PendingAgeSecs > 91 {
		t.Fatalf("entry=%+v", entry)
	}
	missing, foreign := tr.ApplyReadBack(map[string]struct{}{"192.0.2.99": {}})
	if len(missing) != 1 || len(foreign) != 1 {
		t.Fatalf("missing=%v foreign=%v", missing, foreign)
	}
	missing, _ = tr.ApplyReadBack(map[string]struct{}{"192.0.2.1": {}})
	if len(missing) != 0 {
		t.Fatalf("missing=%v", missing)
	}
	entry, _, _ = tr.Lookup("192.0.2.1")
	if entry.Pending || entry.VerifiedPresent == nil || !*entry.VerifiedPresent {
		t.Fatalf("entry=%+v", entry)
	}
}

func TestReplaceBaselineRecordsDropped(t *testing.T) {
	tr := New(10, ModeCap, testLogger())
	selected := []lapi.Decision{claimDecision(1, "192.0.2.1", "CAPI"), claimDecision(2, "192.0.2.2", "crowdsec")}
	dropped := []lapi.Decision{claimDecision(3, "192.0.2.3", "CAPI")}
	tr.ReplaceBaseline(selected, dropped)
	if got := tr.DesiredValues(); len(got) != 2 {
		t.Fatalf("desired=%v", got)
	}
	entry, _, _ := tr.Lookup("192.0.2.3")
	if entry.Desired || entry.Reason != ReasonScore {
		t.Fatalf("entry=%+v", entry)
	}
	entry, _, _ = tr.Lookup("192.0.2.2")
	if !entry.Desired || entry.Reason != ReasonLocal {
		t.Fatalf("entry=%+v", entry)
	}
}

func TestCanonicalValue(t *testing.T) {
	if got := CanonicalValue("2001:0DB8:0000:0000:0000:0000:0000:0001"); got != "2001:db8::1" {
		t.Fatalf("got %s", got)
	}
	if got := CanonicalValue("192.0.2.55/24"); got != "192.0.2.0/24" {
		t.Fatalf("got %s", got)
	}
}

func TestUnknownClaimOnUnselectedValueHeld(t *testing.T) {
	tr := New(1, ModeCap, testLogger())
	tr.FilterStream(&lapi.DecisionStream{New: []lapi.Decision{claimDecision(1, "192.0.2.1", "CAPI")}})
	// 192.0.2.2 is known but capacity-dropped (unselected).
	tr.FilterStream(&lapi.DecisionStream{New: []lapi.Decision{claimDecision(2, "192.0.2.2", "CAPI")}})
	// A deletion for a claim never observed must be held, not sent
	// downstream by value: it could remove a hidden local or foreign
	// entry for that value.
	_, deleted := tr.FilterStream(&lapi.DecisionStream{
		Deleted: []lapi.Decision{claimDecision(99, "192.0.2.2", "crowdsec")},
	})
	if len(deleted) != 0 {
		t.Fatalf("unknown-claim deletion on unselected value sent: %+v", deleted)
	}
	// Same while a selected claim remains on the value.
	_, deleted = tr.FilterStream(&lapi.DecisionStream{
		Deleted: []lapi.Decision{claimDecision(98, "192.0.2.1", "crowdsec")},
	})
	if len(deleted) != 0 {
		t.Fatalf("unknown-claim deletion on selected value sent: %+v", deleted)
	}
	if entry, _, known := tr.Lookup("192.0.2.1"); !known || !entry.Desired {
		t.Fatalf("selected entry disturbed: %+v known=%v", entry, known)
	}
}

func TestUnknownDeletionPassesWithoutBaseline(t *testing.T) {
	tr := New(10, ModeCap, nil)
	d := claimDecision(9, "192.0.2.9", "CAPI")
	_, deleted := tr.FilterStream(&lapi.DecisionStream{Deleted: []lapi.Decision{d}})
	if len(deleted) != 1 {
		t.Fatalf("deleted=%+v, want pass-through before any full sync", deleted)
	}
}

func TestUnsupportedDeletionForwarded(t *testing.T) {
	tr := New(10, ModeCap, nil)
	tr.ReplaceBaseline(nil, nil)
	d := claimDecision(7, "192.0.2.7", "CAPI")
	d.Type = "captcha"
	tr.FilterStream(&lapi.DecisionStream{New: []lapi.Decision{d}})
	_, deleted := tr.FilterStream(&lapi.DecisionStream{Deleted: []lapi.Decision{d}})
	if len(deleted) != 1 {
		t.Fatalf("deleted=%+v, want forwarded", deleted)
	}
}
