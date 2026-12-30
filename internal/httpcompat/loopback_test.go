package httpcompat_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/ndx-au/agent-live/internal/httpcompat"
	"github.com/ndx-au/agent-live/internal/hub"
)

type stubResolver struct {
	results map[string][]netip.Addr
	err     error
	calls   int
}

func (r *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	ips, ok := r.results[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return ips, nil
}

func TestValidateLoopbackAddr_Valid(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		addr        string
		resolver    *stubResolver
		wantNetwork string
		wantCanon   string
	}{
		{
			name:        "ipv4 loopback explicit port",
			addr:        "127.0.0.1:18789",
			wantNetwork: "tcp4",
			wantCanon:   "127.0.0.1:18789",
		},
		{
			name:        "ipv4 loopback ephemeral port",
			addr:        "127.0.0.1:0",
			wantNetwork: "tcp4",
			wantCanon:   "127.0.0.1:0",
		},
		{
			name:        "ipv4 loopback 127.0.0.2",
			addr:        "127.0.0.2:18789",
			wantNetwork: "tcp4",
			wantCanon:   "127.0.0.2:18789",
		},
		{
			name:        "ipv6 loopback",
			addr:        "[::1]:18789",
			wantNetwork: "tcp6",
			wantCanon:   "[::1]:18789",
		},
		{
			name: "hostname resolving strictly to loopback prefers ipv4",
			addr: "localhost:18789",
			resolver: &stubResolver{
				results: map[string][]netip.Addr{
					"localhost": {
						netip.MustParseAddr("::1"),
						netip.MustParseAddr("127.0.0.1"),
					},
				},
			},
			wantNetwork: "tcp4",
			wantCanon:   "127.0.0.1:18789",
		},
		{
			name: "hostname resolving strictly to ipv6 loopback",
			addr: "localhost6:18789",
			resolver: &stubResolver{
				results: map[string][]netip.Addr{
					"localhost6": {netip.MustParseAddr("::1")},
				},
			},
			wantNetwork: "tcp6",
			wantCanon:   "[::1]:18789",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := tc.resolver
			if res == nil {
				res = &stubResolver{}
			}
			network, canon, err := httpcompat.ValidateLoopbackAddrWithResolver(context.Background(), tc.addr, res)
			if err != nil {
				t.Fatalf("ValidateLoopbackAddr(%q) unexpected error: %v", tc.addr, err)
			}
			if network != tc.wantNetwork {
				t.Fatalf("network = %q, want %q", network, tc.wantNetwork)
			}
			if canon != tc.wantCanon {
				t.Fatalf("canonicalAddr = %q, want %q", canon, tc.wantCanon)
			}
		})
	}
}

// Known-bad control (SEC-01): Reject non-loopback, wildcard, empty-host,
// IPv4-mapped IPv6, zoned, malformed, and mixed-DNS addresses BEFORE net.Listen.
func TestKnownBad_NonLoopbackBindRejected(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		addr     string
		resolver *stubResolver
		wantErr  error
	}{
		{name: "ipv4 wildcard", addr: "0.0.0.0:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "ipv6 wildcard", addr: "[::]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "ipv6 expanded wildcard", addr: "[0:0:0:0:0:0:0:0]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "empty host wildcard", addr: ":18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "non-loopback ipv4 doc", addr: "192.0.2.1:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "non-loopback private ipv4", addr: "10.0.0.1:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "non-loopback ipv6 doc", addr: "[2001:db8::1]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "link-local ipv6", addr: "[fe80::1]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "zoned ipv6 loopback", addr: "[::1%lo]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "ipv4-mapped wildcard", addr: "[::ffff:0.0.0.0]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "ipv4-mapped non-loopback", addr: "[::ffff:192.0.2.1]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "ipv4-mapped loopback rejected", addr: "[::ffff:127.0.0.1]:18789", wantErr: httpcompat.ErrNonLoopbackAddress},
		{name: "empty addr", addr: "", wantErr: httpcompat.ErrInvalidListenAddr},
		{name: "missing port", addr: "127.0.0.1", wantErr: httpcompat.ErrInvalidListenAddr},
		{name: "empty port", addr: "127.0.0.1:", wantErr: httpcompat.ErrInvalidListenAddr},
		{name: "port overflow", addr: "127.0.0.1:70000", wantErr: httpcompat.ErrInvalidListenAddr},
		{name: "negative port", addr: "127.0.0.1:-1", wantErr: httpcompat.ErrInvalidListenAddr},
		{name: "non-numeric port", addr: "127.0.0.1:http", wantErr: httpcompat.ErrInvalidListenAddr},
		{
			name: "hostname resolving to non-loopback",
			addr: "public.example:18789",
			resolver: &stubResolver{
				results: map[string][]netip.Addr{
					"public.example": {netip.MustParseAddr("192.0.2.1")},
				},
			},
			wantErr: httpcompat.ErrNonLoopbackAddress,
		},
		{
			name: "hostname resolving to mixed loopback and non-loopback",
			addr: "mixed.example:18789",
			resolver: &stubResolver{
				results: map[string][]netip.Addr{
					"mixed.example": {
						netip.MustParseAddr("127.0.0.1"),
						netip.MustParseAddr("192.0.2.1"),
					},
				},
			},
			wantErr: httpcompat.ErrNonLoopbackAddress,
		},
		{
			name:     "unresolvable hostname fails closed",
			addr:     "nxdomain.invalid:18789",
			resolver: &stubResolver{results: map[string][]netip.Addr{}},
			wantErr:  httpcompat.ErrNonLoopbackAddress,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var ln net.Listener
			var err error
			if tc.resolver != nil {
				ln, err = httpcompat.ListenLoopbackTCPWithResolver(context.Background(), tc.addr, tc.resolver)
			} else {
				ln, err = httpcompat.ListenLoopbackTCP(tc.addr)
			}
			if err == nil {
				_ = ln.Close()
				t.Fatalf("ListenLoopbackTCP(%q) unexpectedly succeeded and bound %s", tc.addr, ln.Addr())
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ListenLoopbackTCP(%q) err = %v, want errors.Is(..., %v)", tc.addr, err, tc.wantErr)
			}
		})
	}
}

func TestListenLoopbackTCP_BindsIPv4AndIPv6(t *testing.T) {
	t.Parallel()

	ln4, err := httpcompat.ListenLoopbackTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenLoopbackTCP(127.0.0.1:0) failed: %v", err)
	}
	defer ln4.Close()

	tcp4, ok := ln4.Addr().(*net.TCPAddr)
	if !ok || !tcp4.IP.IsLoopback() || tcp4.Port == 0 {
		t.Fatalf("unexpected bound IPv4 addr: %v", ln4.Addr())
	}

	ln6, err := httpcompat.ListenLoopbackTCP("[::1]:0")
	if err != nil {
		t.Logf("IPv6 loopback unavailable in sandbox (skipping IPv6 bind check): %v", err)
		return
	}
	defer ln6.Close()

	tcp6, ok := ln6.Addr().(*net.TCPAddr)
	if !ok || !tcp6.IP.IsLoopback() || tcp6.Port == 0 {
		t.Fatalf("unexpected bound IPv6 addr: %v", ln6.Addr())
	}
}

type fakeNonLoopbackListener struct {
	addr net.Addr
}

func (f fakeNonLoopbackListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (f fakeNonLoopbackListener) Close() error              { return nil }
func (f fakeNonLoopbackListener) Addr() net.Addr            { return f.addr }

func TestServerServe_RejectsNonLoopbackListenerDefenseInDepth(t *testing.T) {
	t.Parallel()

	h, err := hub.New(hub.Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	srv, err := httpcompat.New(httpcompat.Config{
		Hub:            h,
		InsecureNoAuth: true,
	})
	if err != nil {
		t.Fatalf("httpcompat.New: %v", err)
	}

	for _, badAddr := range []net.Addr{
		&net.TCPAddr{IP: net.IPv4zero, Port: 18789},
		&net.TCPAddr{IP: net.IPv6zero, Port: 18789},
		&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 18789},
	} {
		err := srv.Serve(fakeNonLoopbackListener{addr: badAddr})
		if !errors.Is(err, httpcompat.ErrNonLoopbackAddress) {
			t.Fatalf("Serve(%v) = %v, want ErrNonLoopbackAddress", badAddr, err)
		}
	}
}
