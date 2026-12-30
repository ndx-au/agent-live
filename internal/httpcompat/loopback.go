package httpcompat

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/uds"
)

const defaultResolveTimeout = 2 * time.Second

// HostResolver resolves hostnames to IP addresses during loopback validation.
// *net.Resolver satisfies this interface.
type HostResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// isStrictLoopbackIP reports whether ip is a pure IPv4 loopback (127.0.0.0/8)
// or pure IPv6 loopback (::1), rejecting zones, unspecified addresses,
// non-loopback addresses, and IPv4-mapped IPv6 addresses fail-closed.
func isStrictLoopbackIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	return ip.IsLoopback()
}

// ValidateLoopbackAddr validates that addr specifies an explicit host and
// numeric port resolving strictly to loopback (127.0.0.0/8 or ::1).
// Wildcards (0.0.0.0, ::), empty hosts (:port), non-loopback IPs, IPv4-mapped
// IPv6 literals, zoned addresses, and hostnames returning any non-loopback IP
// fail closed before any socket is bound (SEC-01).
//
// It returns the explicit IP-family network ("tcp4" or "tcp6") and a canonical
// literal IP:port string so callers bind the exact validated address without
// TOCTOU re-resolution.
func ValidateLoopbackAddr(addr string) (network string, canonicalAddr string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultResolveTimeout)
	defer cancel()
	return ValidateLoopbackAddrWithResolver(ctx, addr, net.DefaultResolver)
}

// ValidateLoopbackAddrWithResolver validates addr using the provided HostResolver.
func ValidateLoopbackAddrWithResolver(ctx context.Context, addr string, resolver HostResolver) (network string, canonicalAddr string, err error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", "", fmt.Errorf("%w: empty listen address", ErrInvalidListenAddr)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidListenAddr, err)
	}
	if host == "" {
		return "", "", fmt.Errorf("%w: empty host in %q would bind wildcard", ErrNonLoopbackAddress, addr)
	}
	if portStr == "" {
		return "", "", fmt.Errorf("%w: empty port in %q", ErrInvalidListenAddr, addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", "", fmt.Errorf("%w: port %q must be a numeric TCP port 0..65535", ErrInvalidListenAddr, portStr)
	}

	// Literal IP path (fast, zero DNS lookups).
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !isStrictLoopbackIP(ip) {
			return "", "", fmt.Errorf("%w: address %q is not strictly loopback (127.0.0.1 or [::1])", ErrNonLoopbackAddress, addr)
		}
		return tcpNetworkForIP(ip), net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
	}

	// Hostname path: resolve and require EVERY returned IP to be strictly loopback.
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), defaultResolveTimeout)
		defer cancel()
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", "", fmt.Errorf("%w: resolve %q: %v", ErrNonLoopbackAddress, host, err)
	}
	if len(ips) == 0 {
		return "", "", fmt.Errorf("%w: hostname %q resolved to zero addresses", ErrNonLoopbackAddress, host)
	}

	var chosen netip.Addr
	for _, ip := range ips {
		if !isStrictLoopbackIP(ip) {
			return "", "", fmt.Errorf("%w: hostname %q resolved to non-loopback address %s", ErrNonLoopbackAddress, host, ip)
		}
		if !chosen.IsValid() || (chosen.Is6() && ip.Is4()) {
			// Prefer IPv4 loopback when both 127.0.0.1 and ::1 are returned
			// so IPv6-disabled hosts work cleanly.
			chosen = ip
		}
	}
	return tcpNetworkForIP(chosen), net.JoinHostPort(chosen.String(), strconv.Itoa(port)), nil
}

func tcpNetworkForIP(ip netip.Addr) string {
	if ip.Is4() {
		return "tcp4"
	}
	return "tcp6"
}

// ListenLoopbackTCP validates addr fail-closed (SEC-01) and binds a loopback
// TCP listener using explicit "tcp4" or "tcp6" networking so non-loopback or
// wildcard sockets are never opened.
func ListenLoopbackTCP(addr string) (net.Listener, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultResolveTimeout)
	defer cancel()
	return ListenLoopbackTCPWithResolver(ctx, addr, net.DefaultResolver)
}

// ListenLoopbackTCPWithResolver validates addr with resolver before binding.
func ListenLoopbackTCPWithResolver(ctx context.Context, addr string, resolver HostResolver) (net.Listener, error) {
	network, canonical, err := ValidateLoopbackAddrWithResolver(ctx, addr, resolver)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen(network, canonical)
	if err != nil {
		return nil, fmt.Errorf("bind loopback http listener %s (%s): %w", canonical, network, err)
	}
	return ln, nil
}

// ListenUnix binds a hardened AF_UNIX listener for --http-socket using
// internal/uds.Listen (SEC-02).
func ListenUnix(opts uds.ListenOptions) (*uds.Listener, error) {
	return uds.Listen(opts)
}

// NewUnixHTTPClient returns an *http.Client configured to send HTTP/1.1
// requests over an AF_UNIX socket path.
func NewUnixHTTPClient(socketPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableCompression: true,
	}
	return &http.Client{Transport: tr}
}

// validateListenerAddr enforces defense-in-depth inside Server.Serve so even a
// caller-constructed net.Listener cannot expose HTTP on a non-loopback TCP IP.
func validateListenerAddr(addr net.Addr) error {
	if addr == nil {
		return fmt.Errorf("%w: listener address is nil", ErrUnsupportedTransport)
	}
	switch a := addr.(type) {
	case *net.UnixAddr:
		return nil
	case *net.TCPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return fmt.Errorf("%w: listener TCP address %q has invalid IP", ErrNonLoopbackAddress, addr.String())
		}
		if a.Zone != "" {
			return fmt.Errorf("%w: listener TCP address %q has non-empty zone", ErrNonLoopbackAddress, addr.String())
		}
		ip = ip.Unmap()
		if !isStrictLoopbackIP(ip) {
			return fmt.Errorf("%w: listener bound to non-loopback address %q", ErrNonLoopbackAddress, addr.String())
		}
		return nil
	default:
		if strings.HasPrefix(addr.Network(), "unix") {
			return nil
		}
		return fmt.Errorf("%w: unsupported listener network %q", ErrUnsupportedTransport, addr.Network())
	}
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return isStrictLoopbackIP(ip)
}

// validateLoopbackBrowserGuard enforces defense-in-depth browser and
// DNS-rebinding protections on loopback TCP (--http-listen) requests while
// leaving AF_UNIX (--http-socket) callers untouched (ADR 0002 / SEC-01):
//  1. Reject any request carrying an HTTP Origin header with 403 Forbidden
//     (and never emit permissive CORS headers).
//  2. Reject any request whose Host authority is missing, duplicated,
//     conflicting, or not a valid loopback authority (127.0.0.0/8[:port],
//     [::1][:port], or case-insensitive localhost[:port] with strict port
//     1..65535 validation) with 403 Forbidden.
func validateLoopbackBrowserGuard(r *http.Request) (code, msg string, ok bool) {
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Origin") && len(vals) > 0 {
			return "browser_origin_rejected", "browser Origin header rejected on loopback HTTP listener", false
		}
	}

	var hostHdrs []string
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") {
			hostHdrs = append(hostHdrs, vals...)
		}
	}
	if len(hostHdrs) > 1 || (len(hostHdrs) == 1 && r.Host != "" && hostHdrs[0] != r.Host) {
		return "invalid_host", "duplicate or conflicting Host header rejected", false
	}
	host := r.Host
	if host == "" && len(hostHdrs) == 1 {
		host = hostHdrs[0]
	}
	if !isValidLoopbackHost(host) {
		return "invalid_host", "missing or non-loopback Host header rejected", false
	}
	return "", "", true
}

// isValidLoopbackHost validates that host is strictly one of:
//   - IPv4 loopback literal (127.x.x.x[:port], strict dotted quad)
//   - Bracketed pure IPv6 loopback literal ([::1][:port], no zone/v4-in-v6)
//   - Case-insensitive "localhost"[:port] (rejecting evil.localhost, etc.)
//
// When a port is present, it must be a canonical decimal TCP port 1..65535.
func isValidLoopbackHost(raw string) bool {
	if raw == "" {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '?' || c == '#' || c == '@' || c == '\\' {
			return false
		}
	}

	if raw[0] == '[' {
		closeIdx := strings.IndexByte(raw, ']')
		if closeIdx <= 1 {
			return false
		}
		ipLit := raw[1:closeIdx]
		rest := raw[closeIdx+1:]
		if rest != "" {
			if rest[0] != ':' || !isValidTCPPort(rest[1:]) {
				return false
			}
		}
		ip, err := netip.ParseAddr(ipLit)
		if err != nil {
			return false
		}
		return ip.Is6() && isStrictLoopbackIP(ip)
	}

	if strings.ContainsAny(raw, "[]") {
		return false
	}

	host := raw
	if colonIdx := strings.IndexByte(raw, ':'); colonIdx >= 0 {
		// Unbracketed Host must have at most one ':' (reject bare "::1").
		if strings.IndexByte(raw[colonIdx+1:], ':') >= 0 {
			return false
		}
		portStr := raw[colonIdx+1:]
		if !isValidTCPPort(portStr) {
			return false
		}
		host = raw[:colonIdx]
	}

	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Is4() && isStrictLoopbackIP(ip)
}

func isValidTCPPort(portStr string) bool {
	if len(portStr) == 0 || len(portStr) > 5 || portStr[0] == '0' {
		return false
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return false
		}
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}
