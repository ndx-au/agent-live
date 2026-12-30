package brokerclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ndx-au/agent-live/internal/uds"
)

const (
	defaultMaxIdleConns    = 16
	defaultIdleConnTimeout = 30 * time.Second
	brokerHostURL          = "http://broker"
)

// Client is a concurrency-safe HTTP-over-AF_UNIX client for the ndx-netd
// /broker/v1/* local IPC API. Call Close when finished to cancel in-flight
// requests and release idle connections.
type Client struct {
	tr             *http.Transport
	ctx            context.Context
	cancel         context.CancelFunc
	requestTimeout time.Duration
	closeOnce      sync.Once
}

// New creates a Client connected to an ndx-netd Unix domain socket path.
// The socket path is validated fail-closed with uds.ValidateSocketPath
// (< 104-byte sun_path, no NUL bytes, no WSL2 /mnt/* DrvFs paths).
func New(socketPath string) (*Client, error) {
	clean, err := uds.ValidateSocketPath(socketPath, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	dialer := &net.Dialer{}
	return NewWithDialer(func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", clean)
	})
}

// NewWithDialer creates a Client using a custom connection dialer (intended
// for deterministic unit tests and injected IPC descriptors).
func NewWithDialer(dial func(context.Context) (net.Conn, error)) (*Client, error) {
	if dial == nil {
		return nil, fmt.Errorf("%w: dial function is required", ErrInvalidRequest)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx)
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: MaxResponseHeaderBytes,
		MaxIdleConns:           defaultMaxIdleConns,
		MaxIdleConnsPerHost:    defaultMaxIdleConns,
		IdleConnTimeout:        defaultIdleConnTimeout,
	}
	return &Client{
		tr:             tr,
		ctx:            ctx,
		cancel:         cancel,
		requestTimeout: DefaultRequestTimeout,
	}, nil
}

// Close cancels all in-flight broker requests and closes idle connections.
// Subsequent calls fail closed with ErrClosed. Close is safe to call multiple
// times and concurrently with active requests.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.tr.CloseIdleConnections()
	})
	return nil
}

// Identity calls GET /broker/v1/identity, returning the local principal's
// Summary and the single-use Ndx-Request-Id nonce issued by the broker.
// Fails closed with ErrMissingNonce if the broker omits or blanks the nonce
// header.
func (c *Client) Identity(ctx context.Context) (Summary, string, error) {
	reqCtx, cancel, err := c.deriveRequestContext(ctx)
	if err != nil {
		return Summary{}, "", err
	}
	defer cancel()
	return c.identityWithContext(ctx, reqCtx)
}

func (c *Client) identityWithContext(callerCtx, reqCtx context.Context) (Summary, string, error) {
	var summary Summary
	nonce, err := c.doJSON(callerCtx, reqCtx, http.MethodGet, "identity", "", nil, &summary)
	if err != nil {
		return Summary{}, "", err
	}
	if err := summary.Validate(); err != nil {
		return Summary{}, "", err
	}
	if summary.DeviceID == "" {
		return Summary{}, "", fmt.Errorf("%w: identity summary missing device_id", ErrProtocol)
	}
	if nonce == "" || strings.TrimSpace(nonce) != nonce || hasControlChar(nonce) {
		return Summary{}, "", fmt.Errorf("%w: %w", ErrProtocol, ErrMissingNonce)
	}
	return summary, nonce, nil
}

// Resolve calls GET /broker/v1/resolve?name=<escaped> and returns the resolved
// peer identity and advertised services. Rejects empty or malformed names
// client-side before touching the broker socket.
func (c *Client) Resolve(ctx context.Context, name string) (Discovery, error) {
	if strings.TrimSpace(name) == "" || hasControlChar(name) {
		return Discovery{}, fmt.Errorf("%w: resolve name is required", ErrInvalidRequest)
	}
	reqCtx, cancel, err := c.deriveRequestContext(ctx)
	if err != nil {
		return Discovery{}, err
	}
	defer cancel()
	var disc Discovery
	if _, err := c.doJSON(ctx, reqCtx, http.MethodGet, "resolve?name="+url.QueryEscape(name), "", nil, &disc); err != nil {
		return Discovery{}, err
	}
	if err := disc.Validate(); err != nil {
		return Discovery{}, err
	}
	return disc, nil
}

// Verify acquires a fresh single-use Ndx-Request-Id nonce via /identity and
// calls POST /broker/v1/verify with ref and optional signed CBOR evidence
// (bounded by MaxWire = 1 MiB).
func (c *Client) Verify(ctx context.Context, ref ServiceRef, evidence []byte) (VerifiedService, error) {
	reqBody := VerifyRequest{ServiceRef: ref}
	if len(evidence) > 0 {
		reqBody.Evidence = evidence
	}
	if err := reqBody.Validate(); err != nil {
		return VerifiedService{}, err
	}
	reqCtx, cancel, err := c.deriveRequestContext(ctx)
	if err != nil {
		return VerifiedService{}, err
	}
	defer cancel()
	_, nonce, err := c.identityWithContext(ctx, reqCtx)
	if err != nil {
		return VerifiedService{}, err
	}
	var verified VerifiedService
	if _, err := c.doJSON(ctx, reqCtx, http.MethodPost, "verify", nonce, reqBody, &verified); err != nil {
		return VerifiedService{}, err
	}
	return verified, nil
}

// Call validates op strictly client-side, acquires a fresh single-use
// Ndx-Request-Id nonce via /identity for every attempt (never reusing a nonce
// across retries while keeping op.OperationID intact for C2 upstream
// deduplication), calls POST /broker/v1/call, decodes the base64 response body,
// and enforces frame (2 MiB), decoded body (1 MiB), and redirect refusal guards.
func (c *Client) Call(ctx context.Context, op Call) (Response, error) {
	if err := op.Validate(); err != nil {
		return Response{}, err
	}
	reqCtx, cancel, err := c.deriveRequestContext(ctx)
	if err != nil {
		return Response{}, err
	}
	defer cancel()
	_, nonce, err := c.identityWithContext(ctx, reqCtx)
	if err != nil {
		return Response{}, err
	}
	var resp Response
	if _, err := c.doJSON(ctx, reqCtx, http.MethodPost, "call", nonce, op, &resp); err != nil {
		return Response{}, err
	}
	if err := resp.Validate(); err != nil {
		return Response{}, err
	}
	return resp, nil
}

// Diagnostics calls GET /broker/v1/diagnostics and returns public lifecycle
// metadata for the local ndx-netd principal.
func (c *Client) Diagnostics(ctx context.Context) (Status, error) {
	reqCtx, cancel, err := c.deriveRequestContext(ctx)
	if err != nil {
		return Status{}, err
	}
	defer cancel()
	var st Status
	if _, err := c.doJSON(ctx, reqCtx, http.MethodGet, "diagnostics", "", nil, &st); err != nil {
		return Status{}, err
	}
	return st, nil
}

func (c *Client) deriveRequestContext(callerCtx context.Context) (context.Context, context.CancelFunc, error) {
	if callerCtx == nil {
		return nil, nil, fmt.Errorf("%w: nil context", ErrInvalidRequest)
	}
	if err := callerCtx.Err(); err != nil {
		return nil, nil, err
	}
	if c.ctx.Err() != nil {
		return nil, nil, ErrClosed
	}
	timeout := c.requestTimeout
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	reqCtx, cancel := context.WithTimeout(callerCtx, timeout)
	stop := context.AfterFunc(c.ctx, cancel)
	if c.ctx.Err() != nil {
		stop()
		cancel()
		return nil, nil, ErrClosed
	}
	return reqCtx, func() {
		stop()
		cancel()
	}, nil
}

func (c *Client) doJSON(callerCtx, reqCtx context.Context, method, relPath, nonce string, input, output any) (string, error) {
	var bodyReader io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return "", fmt.Errorf("%w: failed to encode broker request", ErrInvalidRequest)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, brokerHostURL+PathPrefix+relPath, bodyReader)
	if err != nil {
		return "", fmt.Errorf("%w: failed to build broker request", ErrInvalidRequest)
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if nonce != "" {
		req.Header.Set(NonceHeader, nonce)
	}

	// Use RoundTrip directly so HTTP 3xx redirects are never followed automatically.
	resp, err := c.tr.RoundTrip(req)
	if err != nil {
		return "", c.classifyTransportErr(callerCtx, reqCtx, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode/100 == 3 {
			return "", fmt.Errorf("%w: %w (HTTP %d)", ErrProtocol, ErrRedirectRefused, resp.StatusCode)
		}
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxWireErrorBodyBytes+1))
		if readErr != nil {
			return "", c.classifyTransportErr(callerCtx, reqCtx, readErr)
		}
		return "", ParseErrorResponse(resp.StatusCode, errBody)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBrokerFrame+1))
	if err != nil {
		return "", c.classifyTransportErr(callerCtx, reqCtx, err)
	}
	if len(raw) > MaxBrokerFrame {
		return "", &BrokerError{
			HTTPStatus: http.StatusRequestEntityTooLarge,
			Code:       CodeLimit,
			Message:    "broker response exceeded 2 MiB wire frame limit",
			cause:      ErrFrameTooLarge,
		}
	}
	if err := decodeStrictJSON(raw, output); err != nil {
		return "", err
	}
	return resp.Header.Get(NonceHeader), nil
}

func (c *Client) classifyTransportErr(callerCtx, reqCtx context.Context, err error) error {
	if callerCtx.Err() != nil {
		return callerCtx.Err()
	}
	if c.ctx.Err() != nil {
		return ErrClosed
	}
	if reqCtx.Err() != nil {
		return reqCtx.Err()
	}
	return err
}
