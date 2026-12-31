package workload

import (
	"context"
	"errors"
	"net"
	"time"
)

// PeerDialer allows one more try before any TLS or HTTP bytes are sent. Leave
// room for the handshake inside the shortest (two second) request deadline.
func PeerDialer(dialDNS func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	newDialer := func(timeout time.Duration) *net.Dialer {
		return &net.Dialer{Timeout: timeout, Resolver: &net.Resolver{PreferGo: true, Dial: dialDNS}}
	}
	first := newDialer(750 * time.Millisecond)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := first.DialContext(ctx, network, addr)
		var timeout net.Error
		if err == nil || ctx.Err() != nil || !errors.As(err, &timeout) || !timeout.Timeout() {
			return conn, err
		}
		// A fresh resolver cannot join a stalled lookup shared by other callers.
		return newDialer(time.Second).DialContext(ctx, network, addr)
	}
}
