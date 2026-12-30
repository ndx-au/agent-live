// Package grpcserver hosts agentlive.v1.ChatService and grpc.health.v1.Health
// over hardened AF_UNIX sockets with default-ON Ed25519 request authentication,
// kernel peer-credential origin stamping, connection limits, HTTP/2 keepalives,
// and graceful shutting_down drain.
package grpcserver

import (
	"context"
	"fmt"
	"net"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// AuthMethodGRPC is the canonical method token signed for all gRPC RPCs (FR-32).
const AuthMethodGRPC = "GRPC"

// MarshalCanonicalProto serializes msg deterministically for Ed25519 request
// signing and verification across unary RPCs and streaming Watch requests.
func MarshalCanonicalProto(msg proto.Message) ([]byte, error) {
	if msg == nil {
		return nil, nil
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(msg)
}

// SignContext computes canonical Ed25519 authentication metadata for fullMethod
// and req, returning a derived context with outgoing x-alchat-* metadata set.
func SignContext(ctx context.Context, kp *auth.KeyPair, fullMethod string, req proto.Message, now time.Time) (context.Context, error) {
	nonce, err := auth.GenerateNonce()
	if err != nil {
		return nil, err
	}
	return SignContextWithNonce(ctx, kp, fullMethod, req, now, nonce)
}

// SignContextWithNonce computes canonical Ed25519 authentication metadata using
// an explicit 32-char lowercase hex nonce.
func SignContextWithNonce(ctx context.Context, kp *auth.KeyPair, fullMethod string, req proto.Message, now time.Time, nonce string) (context.Context, error) {
	body, err := MarshalCanonicalProto(req)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical proto for %s: %w", fullMethod, err)
	}
	hdrs, err := auth.SignRequestWithNonce(kp, AuthMethodGRPC, fullMethod, body, now, nonce)
	if err != nil {
		return nil, err
	}
	return AttachAuthHeaders(ctx, hdrs), nil
}

// AttachAuthHeaders sets the four canonical x-alchat-* headers in outgoing gRPC
// metadata, replacing any prior values to prevent duplicate-header smuggling.
func AttachAuthHeaders(ctx context.Context, hdrs auth.RequestHeaders) context.Context {
	md, ok := metadata.FromOutgoingContext(ctx)
	if ok {
		md = md.Copy()
	} else {
		md = metadata.New(nil)
	}
	md.Set(auth.HeaderKey, hdrs.KeyID)
	md.Set(auth.HeaderTS, hdrs.TS)
	md.Set(auth.HeaderNonce, hdrs.Nonce)
	md.Set(auth.HeaderSig, hdrs.Sig)
	return metadata.NewOutgoingContext(ctx, md)
}

// UnaryClientInterceptor signs every outgoing unary gRPC request with kp using
// the exact canonical protobuf contract expected by Server.
func UnaryClientInterceptor(kp *auth.KeyPair, clock func() time.Time) grpc.UnaryClientInterceptor {
	if clock == nil {
		clock = time.Now
	}
	return func(
		ctx context.Context,
		method string,
		req, reply any,
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		msg, ok := req.(proto.Message)
		if !ok {
			return fmt.Errorf("grpc unary request for %s is not a proto.Message", method)
		}
		signedCtx, err := SignContext(ctx, kp, method, msg, clock().UTC())
		if err != nil {
			return err
		}
		return invoker(signedCtx, method, req, reply, cc, opts...)
	}
}

// WatchSigned signs req canonically and opens a server-streaming ChatService.Watch
// stream. Because gRPC sends stream headers before SendMsg(req), signing Watch
// via WatchSigned guarantees the initial WatchRequest bytes are authenticated in
// the stream's opening metadata.
func WatchSigned(
	ctx context.Context,
	client agentlivev1.ChatServiceClient,
	kp *auth.KeyPair,
	req *agentlivev1.WatchRequest,
	clock func() time.Time,
	opts ...grpc.CallOption,
) (grpc.ServerStreamingClient[agentlivev1.WatchEvent], error) {
	if clock == nil {
		clock = time.Now
	}
	signedCtx, err := SignContext(ctx, kp, agentlivev1.ChatService_Watch_FullMethodName, req, clock().UTC())
	if err != nil {
		return nil, err
	}
	return client.Watch(signedCtx, req, opts...)
}

// DefaultClientKeepaliveParams returns HTTP/2 client keepalive parameters
// paired with the server's keepalive enforcement policy (FR-22).
func DefaultClientKeepaliveParams() keepalive.ClientParameters {
	return keepalive.ClientParameters{
		Time:                15 * time.Second,
		Timeout:             5 * time.Second,
		PermitWithoutStream: true,
	}
}

// DialUnix opens a gRPC ClientConn over a local AF_UNIX socket with HTTP/2
// keepalives and, when kp != nil, automatic Ed25519 unary request signing.
func DialUnix(socketPath string, kp *auth.KeyPair, extraOpts ...grpc.DialOption) (*grpc.ClientConn, error) {
	opts := []grpc.DialOption{
		grpc.WithContextDialer(uds.DialContext),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithKeepaliveParams(DefaultClientKeepaliveParams()),
	}
	if kp != nil {
		opts = append(opts, grpc.WithUnaryInterceptor(UnaryClientInterceptor(kp, nil)))
	}
	opts = append(opts, extraOpts...)
	return grpc.NewClient("passthrough:///"+socketPath, opts...)
}

// DialLoopbackTCP opens a gRPC ClientConn to a fail-closed loopback TCP address
// (127.0.0.0/8, [::1], or localhost resolving strictly to loopback) with HTTP/2
// keepalives and, when kp != nil, automatic Ed25519 unary request signing.
func DialLoopbackTCP(addr string, kp *auth.KeyPair, extraOpts ...grpc.DialOption) (*grpc.ClientConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), loopbackLookupTimeout)
	defer cancel()
	return DialTCP(ctx, addr, kp, extraOpts...)
}

// DialTCP validates addr against the fail-closed loopback policy using ctx and
// opens a gRPC ClientConn directly to the validated loopback IP:port (zero DNS
// TOCTOU), with HTTP/2 keepalives and optional Ed25519 unary signing.
func DialTCP(ctx context.Context, addr string, kp *auth.KeyPair, extraOpts ...grpc.DialOption) (*grpc.ClientConn, error) {
	ap, err := resolveLoopbackAddrPort(ctx, addr)
	if err != nil {
		return nil, err
	}
	network := "tcp4"
	if ap.Addr().Is6() {
		network = "tcp6"
	}
	targetAddr := ap.String()
	dialer := func(dialCtx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(dialCtx, network, targetAddr)
	}
	opts := []grpc.DialOption{
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithKeepaliveParams(DefaultClientKeepaliveParams()),
	}
	if kp != nil {
		opts = append(opts, grpc.WithUnaryInterceptor(UnaryClientInterceptor(kp, nil)))
	}
	opts = append(opts, extraOpts...)
	return grpc.NewClient("passthrough:///"+targetAddr, opts...)
}
