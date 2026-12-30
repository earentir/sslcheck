package tlsprobe

import (
	"context"
	"net"
	"time"

	"github.com/earentir/sslcheck/internal/netx"
)

type delayDialer struct {
	inner ContextDialer
	gate  *netx.HostDelay
	host  string
}

func (d delayDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.gate.Wait(d.host)
	return d.inner.DialContext(ctx, network, addr)
}

func paceDialer(dialer ContextDialer, timeout time.Duration, host string, gate *netx.HostDelay) ContextDialer {
	if dialer == nil {
		dialer = defaultDialer(timeout)
	}
	if gate == nil || gate.Delay() <= 0 {
		return dialer
	}
	return delayDialer{inner: dialer, gate: gate, host: host}
}

func probeContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout)
}

func tcpDialTimeout(op time.Duration) time.Duration {
	return netx.TCPDialTimeout(op)
}

func defaultDialer(timeout time.Duration) ContextDialer {
	return &net.Dialer{Timeout: tcpDialTimeout(timeout)}
}

// dialTCP opens a TCP connection with an isolated deadline (not shared across probe steps).
func dialTCP(dialer ContextDialer, timeout time.Duration, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = defaultDialer(timeout)
	}
	ctx, cancel := probeContext(timeout)
	defer cancel()
	return dialer.DialContext(ctx, network, addr)
}
