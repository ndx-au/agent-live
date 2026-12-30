package httpcompat

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

// SignHTTPRequest computes the canonical FR-32 Ed25519 signature for req and
// body using kp at timestamp now, setting x-alchat-key, x-alchat-ts,
// x-alchat-nonce, and x-alchat-sig on req.Header.
//
// Canonical signing input:
//
//	"alchat-auth-v1\n" + method + "\n" + req.URL.RequestURI() + "\n" + ts + "\n" + nonce + "\n" + sha256_hex(body)
func SignHTTPRequest(req *http.Request, body []byte, kp *auth.KeyPair, now time.Time) error {
	nonce, err := auth.GenerateNonce()
	if err != nil {
		return err
	}
	return SignHTTPRequestWithNonce(req, body, kp, now, nonce)
}

// SignHTTPRequestWithNonce signs req using an explicit 32-char lowercase hex
// nonce (useful for deterministic unit and replay-rejection tests).
func SignHTTPRequestWithNonce(req *http.Request, body []byte, kp *auth.KeyPair, now time.Time, nonce string) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("%w: http request and URL are required", auth.ErrInvalidArgument)
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	target := req.URL.RequestURI()
	hdrs, err := auth.SignRequestWithNonce(kp, method, target, body, now, nonce)
	if err != nil {
		return err
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set(auth.HeaderKey, hdrs.KeyID)
	req.Header.Set(auth.HeaderTS, hdrs.TS)
	req.Header.Set(auth.HeaderNonce, hdrs.Nonce)
	req.Header.Set(auth.HeaderSig, hdrs.Sig)
	return nil
}

// extractHTTPAuthHeaders reads the four canonical x-alchat-* authentication
// headers from h, failing closed if any header appears more than once (even
// under mixed-case non-canonical map keys).
func extractHTTPAuthHeaders(h http.Header) (auth.RequestHeaders, error) {
	if h == nil {
		return auth.RequestHeaders{}, fmt.Errorf("%w: missing required x-alchat-* authentication headers", auth.ErrUnauthenticated)
	}
	single := func(targetName string) (string, error) {
		var vals []string
		for k, v := range h {
			if strings.EqualFold(k, targetName) {
				vals = append(vals, v...)
			}
		}
		if len(vals) == 0 {
			return "", nil
		}
		if len(vals) > 1 {
			return "", fmt.Errorf("%w: duplicate authentication header %q", auth.ErrUnauthenticated, targetName)
		}
		return strings.TrimSpace(vals[0]), nil
	}

	keyID, err := single(auth.HeaderKey)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	ts, err := single(auth.HeaderTS)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	nonce, err := single(auth.HeaderNonce)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	sig, err := single(auth.HeaderSig)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	return auth.RequestHeaders{
		KeyID: keyID,
		TS:    ts,
		Nonce: nonce,
		Sig:   sig,
	}, nil
}
