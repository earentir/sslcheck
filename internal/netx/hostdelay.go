package netx

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// DefaultSlowDelay is the pause used by --slow when --delay is unset.
const DefaultSlowDelay = 500 * time.Millisecond

// HostDelay paces TCP connects to the same host or domain.
type HostDelay struct {
	delay time.Duration
	mu    sync.Mutex
	next  map[string]time.Time
}

// NewHostDelay returns a gate for delay. Nil means no pacing.
func NewHostDelay(delay time.Duration) *HostDelay {
	if delay <= 0 {
		return nil
	}
	return &HostDelay{delay: delay, next: make(map[string]time.Time)}
}

// Delay returns the configured pause. Zero when h is nil.
func (h *HostDelay) Delay() time.Duration {
	if h == nil {
		return 0
	}
	return h.delay
}

// Wait blocks until the next connect slot for host is due.
func (h *HostDelay) Wait(host string) {
	if h == nil || h.delay <= 0 {
		return
	}
	host = normalizeDelayHost(host)
	h.mu.Lock()
	now := time.Now()
	slot := now
	if t, ok := h.next[host]; ok && t.After(now) {
		slot = t
	}
	h.next[host] = slot.Add(h.delay)
	h.mu.Unlock()
	if wait := time.Until(slot); wait > 0 {
		time.Sleep(wait)
	}
}

func normalizeDelayHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// DelayDialContext waits on gate before each dial. hostKey pins the pace key
// (scan hostname). Empty hostKey uses the dial address host.
func DelayDialContext(dial func(ctx context.Context, network, addr string) (net.Conn, error), gate *HostDelay, hostKey string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if gate == nil || gate.Delay() <= 0 || dial == nil {
		return dial
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		key := hostKey
		if key == "" {
			if h, _, err := net.SplitHostPort(addr); err == nil {
				key = h
			} else {
				key = addr
			}
		}
		gate.Wait(key)
		return dial(ctx, network, addr)
	}
}
