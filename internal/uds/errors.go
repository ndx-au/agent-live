// Package uds implements hardened cross-platform AF_UNIX Unix domain socket
// listening, lifecycle management, and kernel peer-credential extraction for
// agent-live (alchat) using pure Go (CGO_ENABLED=0).
package uds

import "errors"

// Sentinel errors returned by internal/uds.
var (
	ErrInvalidPath         = errors.New("invalid unix socket path")
	ErrPathTooLong         = errors.New("unix socket path exceeds portable sun_path limit (< 104 bytes)")
	ErrWSLDrvFS            = errors.New("unix socket path under /mnt/* is refused on WSL2")
	ErrInsecureParentDir   = errors.New("insecure socket parent directory")
	ErrInvalidSocketMode   = errors.New("invalid unix socket mode")
	ErrSocketBusy          = errors.New("unix socket is already held by a live listener")
	ErrNonSocketPath       = errors.New("existing path at socket location is not a unix socket")
	ErrUnauthorizedPeer    = errors.New("peer credentials rejected by policy")
	ErrPeerCredUnavailable = errors.New("kernel peer credentials unavailable")
)
