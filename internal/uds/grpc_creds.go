//go:build unix

package uds

import (
	"context"
	"errors"
	"fmt"
	"net"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// AuthTypePeerCred is the gRPC AuthInfo type string for UDS kernel peer credentials.
const AuthTypePeerCred = "uds-peercred"

// AuthInfo carries verified kernel peer credentials on a gRPC peer context.
type AuthInfo struct {
	Cred PeerCred
}

// AuthType implements credentials.AuthInfo.
func (AuthInfo) AuthType() string {
	return AuthTypePeerCred
}

// PeerCredFromContext extracts the verified PeerCred attached by
// NewServerCredentials from a gRPC handler context.
func PeerCredFromContext(ctx context.Context) (PeerCred, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.AuthInfo == nil {
		return PeerCred{}, false
	}
	ai, ok := p.AuthInfo.(AuthInfo)
	if !ok {
		return PeerCred{}, false
	}
	return ai.Cred.Clone(), true
}

type serverCredentials struct {
	policy PeerPolicy
}

// NewServerCredentials returns gRPC TransportCredentials that extract kernel
// peer credentials on every accepted AF_UNIX connection and enforce policy
// before any RPC handler runs (FR-21, SEC-03).
func NewServerCredentials(policy PeerPolicy) credentials.TransportCredentials {
	cp := PeerPolicy{
		AllowedUIDs: append([]uint32(nil), policy.AllowedUIDs...),
		AllowedGIDs: append([]uint32(nil), policy.AllowedGIDs...),
	}
	if policy.DefaultUID != nil {
		uid := *policy.DefaultUID
		cp.DefaultUID = &uid
	}
	return &serverCredentials{policy: cp}
}

func (c *serverCredentials) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("uds.NewServerCredentials is for server use only")
}

func (c *serverCredentials) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	cred, err := ExtractPeerCred(rawConn)
	if err != nil {
		return nil, nil, err
	}
	if !c.policy.Allows(cred) {
		return nil, nil, fmt.Errorf("%w: uid=%d gid=%d", ErrUnauthorizedPeer, cred.UID, cred.GID)
	}
	return rawConn, AuthInfo{Cred: cred}, nil
}

func (c *serverCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: AuthTypePeerCred,
		SecurityVersion:  "1.0",
	}
}

func (c *serverCredentials) Clone() credentials.TransportCredentials {
	return NewServerCredentials(c.policy)
}

func (c *serverCredentials) OverrideServerName(string) error {
	return nil
}

// DialContext connects to an AF_UNIX socket path for gRPC WithContextDialer.
func DialContext(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}
