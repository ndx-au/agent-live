package grpcserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// AuthTypeLoopbackTCP is the gRPC AuthInfo type string for verified loopback
// TCP connections.
const AuthTypeLoopbackTCP = "loopback-tcp"

// ErrNonLoopbackAddr indicates an address failed fail-closed loopback validation (SEC-01).
var ErrNonLoopbackAddr = errors.New("non-loopback address rejected")

// loopbackLookupTimeout bounds DNS resolution when validating "localhost".
const loopbackLookupTimeout = 3 * time.Second

// lookupNetIPFn is the resolver function used for "localhost" validation;
// overridable in tests to verify fail-closed behavior on poisoned DNS results.
var lookupNetIPFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// LoopbackAuthInfo carries verified loopback TCP endpoint information attached
// by loopbackServerCredentials on every accepted TCP connection.
type LoopbackAuthInfo struct {
	RemoteAddr string
	LocalAddr  string
}

// AuthType implements credentials.AuthInfo.
func (LoopbackAuthInfo) AuthType() string {
	return AuthTypeLoopbackTCP
}

// loopbackInfoFromContext extracts verified LoopbackAuthInfo from a gRPC handler
// context.
func loopbackInfoFromContext(ctx context.Context) (LoopbackAuthInfo, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.AuthInfo == nil {
		return LoopbackAuthInfo{}, false
	}
	ai, ok := p.AuthInfo.(LoopbackAuthInfo)
	if !ok {
		return LoopbackAuthInfo{}, false
	}
	return ai, true
}

// ValidateLoopbackAddr validates that addr is a strictly loopback host:port
// address and returns the canonical numeric IP:port (preventing DNS TOCTOU).
//
// Fail-closed policy (SEC-01):
//   - Rejects empty strings, missing/malformed ports, and ports outside 0..65535.
//   - Rejects empty host (":18788"), wildcards ("0.0.0.0", "::"), zone-scoped
//     IPv6 literals, IPv4-mapped IPv6 literals ("::ffff:..."), and all
//     non-loopback IPs (e.g., 192.0.2.1, 10.0.0.1, 2001:db8::1).
//   - Accepts literal IPv4 loopback (127.0.0.0/8) and IPv6 loopback (::1).
//   - Accepts "localhost" ONLY if resolution returns at least one IP and EVERY
//     returned IP is strictly loopback, returning a concrete validated loopback
//     IP:port so callers bind/dial the validated IP directly with zero TOCTOU.
//   - Rejects all other hostnames immediately without querying DNS.
func ValidateLoopbackAddr(addr string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), loopbackLookupTimeout)
	defer cancel()
	return ValidateLoopbackAddrContext(ctx, addr)
}

// ValidateLoopbackAddrContext validates addr using ctx for "localhost" lookup.
func ValidateLoopbackAddrContext(ctx context.Context, addr string) (string, error) {
	ap, err := resolveLoopbackAddrPort(ctx, addr)
	if err != nil {
		return "", err
	}
	return ap.String(), nil
}

func resolveLoopbackAddrPort(ctx context.Context, addr string) (netip.AddrPort, error) {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return netip.AddrPort{}, fmt.Errorf("%w: address %q must be non-empty without surrounding whitespace", ErrNonLoopbackAddr, addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: invalid host:port %q: %v", ErrNonLoopbackAddr, addr, err)
	}
	port, err := parseStrictTCPPort(portStr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %v", ErrNonLoopbackAddr, err)
	}
	if host == "" {
		return netip.AddrPort{}, fmt.Errorf("%w: empty host in %q (must specify explicit loopback address like 127.0.0.1 or [::1])", ErrNonLoopbackAddr, addr)
	}

	// Literal IP path (no DNS lookup).
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isStrictLoopbackLiteral(ip) {
			return netip.AddrPort{}, fmt.Errorf("%w: host %q is not a loopback IP", ErrNonLoopbackAddr, host)
		}
		return netip.AddrPortFrom(ip, port), nil
	}

	// Only "localhost" is permitted as a hostname; all other hostnames fail
	// closed immediately without making external DNS lookups.
	if !strings.EqualFold(host, "localhost") {
		return netip.AddrPort{}, fmt.Errorf("%w: hostname %q is not permitted (use 127.0.0.1, [::1], or localhost)", ErrNonLoopbackAddr, host)
	}

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), loopbackLookupTimeout)
		defer cancel()
	}
	ips, err := lookupNetIPFn(ctx, host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("%w: failed to resolve localhost: %v", ErrNonLoopbackAddr, err)
	}

	var chosen netip.Addr
	for _, ip := range ips {
		if !isStrictLoopbackLiteral(ip) {
			return netip.AddrPort{}, fmt.Errorf("%w: localhost resolved to non-loopback address %q", ErrNonLoopbackAddr, ip.String())
		}
		if !chosen.IsValid() || (chosen.Is6() && ip.Is4()) {
			chosen = ip
		}
	}
	return netip.AddrPortFrom(chosen, port), nil
}

func parseStrictTCPPort(portStr string) (uint16, error) {
	if len(portStr) == 0 {
		return 0, errors.New("empty port")
	}
	if len(portStr) > 1 && portStr[0] == '0' {
		return 0, fmt.Errorf("invalid port %q: leading zeros not allowed", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, fmt.Errorf("invalid numeric port %q", portStr)
		}
	}
	n, err := strconv.Atoi(portStr)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("port %q out of range 0..65535", portStr)
	}
	return uint16(n), nil
}

func isStrictLoopbackLiteral(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.Is4In6() && ip.IsLoopback()
}

func isLoopbackNetIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	return addr.IsValid() && addr.Zone() == "" && addr.IsLoopback()
}

func isLoopbackTCPAddr(addr net.Addr) bool {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || tcpAddr == nil {
		return false
	}
	return isLoopbackNetIP(tcpAddr.IP)
}

// ListenLoopbackTCP validates addr fail-closed BEFORE calling net.Listen and
// binds directly to the validated loopback IP address family ("tcp4" or "tcp6")
// so there is zero DNS TOCTOU and zero chance of binding a non-loopback socket.
func ListenLoopbackTCP(addr string) (*net.TCPListener, error) {
	ctx, cancel := context.WithTimeout(context.Background(), loopbackLookupTimeout)
	defer cancel()

	ap, err := resolveLoopbackAddrPort(ctx, addr)
	if err != nil {
		return nil, err
	}
	network := "tcp4"
	if ap.Addr().Is6() {
		network = "tcp6"
	}
	ln, err := net.Listen(network, ap.String())
	if err != nil {
		return nil, fmt.Errorf("listen loopback tcp %s: %w", ap.String(), err)
	}
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok || !isLoopbackTCPAddr(tcpLn.Addr()) {
		_ = ln.Close()
		return nil, fmt.Errorf("%w: bound address %v is not a loopback TCP address", ErrNonLoopbackAddr, ln.Addr())
	}
	return tcpLn, nil
}

type loopbackServerCredentials struct{}

func newLoopbackServerCredentials() credentials.TransportCredentials {
	return &loopbackServerCredentials{}
}

func (c *loopbackServerCredentials) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("grpcserver: loopback server credentials are for server use only")
}

func (c *loopbackServerCredentials) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if rawConn == nil {
		return nil, nil, fmt.Errorf("%w: nil connection", ErrNonLoopbackAddr)
	}
	if !isLoopbackTCPAddr(rawConn.LocalAddr()) {
		return nil, nil, fmt.Errorf("%w: local address %v is not loopback TCP", ErrNonLoopbackAddr, rawConn.LocalAddr())
	}
	if !isLoopbackTCPAddr(rawConn.RemoteAddr()) {
		return nil, nil, fmt.Errorf("%w: remote peer %v is not loopback TCP", ErrNonLoopbackAddr, rawConn.RemoteAddr())
	}
	return rawConn, LoopbackAuthInfo{
		RemoteAddr: rawConn.RemoteAddr().String(),
		LocalAddr:  rawConn.LocalAddr().String(),
	}, nil
}

func (c *loopbackServerCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: AuthTypeLoopbackTCP,
		SecurityVersion:  "1.0",
	}
}

func (c *loopbackServerCredentials) Clone() credentials.TransportCredentials {
	return &loopbackServerCredentials{}
}

func (c *loopbackServerCredentials) OverrideServerName(string) error {
	return nil
}
