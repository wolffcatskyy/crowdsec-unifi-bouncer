package ipset

import (
	"testing"
	"time"
)

const sampleV4 = `Name: crowdsec-blacklists
Type: hash:net
Revision: 6
Header: family inet hashsize 1024 maxelem 65536 timeout 0 bucketsize 12 initval 0x1234
Size in memory: 12345
References: 2
Number of entries: 3
Members:
192.0.2.1 timeout 3600
192.0.2.0/24 timeout 60
198.51.100.7
`

func TestParseHeaderMaxelemAndTimeouts(t *testing.T) {
	set := Parse("crowdsec-blacklists", sampleV4, time.Now())
	if set.MaxElem != 65536 {
		t.Fatalf("maxelem=%d", set.MaxElem)
	}
	if set.Entries != 3 {
		t.Fatalf("entries=%d members=%v", set.Entries, set.Members)
	}
	present, covering := Contains(set, "192.0.2.55")
	if !present || covering != "192.0.2.0/24" {
		t.Fatalf("present=%v covering=%s", present, covering)
	}
}

func TestCompareForeignReported(t *testing.T) {
	set := Parse("crowdsec-blacklists", sampleV4, time.Now())
	div := Compare([]string{"192.0.2.1", "203.0.113.1"}, set)
	if div.MissingCount != 1 || div.MissingDesired[0] != "203.0.113.1" {
		t.Fatalf("div=%+v", div)
	}
	if div.ForeignCount != 2 {
		t.Fatalf("div=%+v", div)
	}
}
