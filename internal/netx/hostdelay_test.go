package netx

import (
	"testing"
	"time"
)

func TestHostDelay_SpacesSameHost(t *testing.T) {
	g := NewHostDelay(40 * time.Millisecond)
	start := time.Now()
	g.Wait("Passivestar.xyz")
	g.Wait("passivestar.xyz:443")
	g.Wait("passivestar.xyz")
	elapsed := time.Since(start)
	if elapsed < 80*time.Millisecond {
		t.Fatalf("expected at least 80ms between 3 same-host waits, got %s", elapsed)
	}
}

func TestHostDelay_DifferentHostsDoNotBlock(t *testing.T) {
	g := NewHostDelay(80 * time.Millisecond)
	start := time.Now()
	g.Wait("a.example")
	g.Wait("b.example")
	if time.Since(start) > 40*time.Millisecond {
		t.Fatalf("different hosts should not wait on each other")
	}
}

func TestNewHostDelay_ZeroIsNil(t *testing.T) {
	if NewHostDelay(0) != nil {
		t.Fatal("zero delay should disable pacing")
	}
}
