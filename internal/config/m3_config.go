package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ndx-au/agent-live/internal/pnx1"
	"github.com/ndx-au/agent-live/internal/uds"
)

// flexUint32List unmarshals either a single JSON integer (e.g. 1001) or a JSON
// array of integers (e.g. [1001, 1002]), rejecting negative or non-integer values.
type flexUint32List []uint32

func (f *flexUint32List) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return errors.New("value must be a non-negative integer or array of non-negative integers")
	}
	if trimmed[0] == '[' {
		var arr []uint32
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		*f = arr
		return nil
	}
	var single uint32
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*f = []uint32{single}
	return nil
}

type stringListFlag struct {
	values []string
	set    bool
}

func (f *stringListFlag) String() string {
	return strings.Join(f.values, ",")
}

func (f *stringListFlag) Set(raw string) error {
	parts := strings.Split(raw, ",")
	if !f.set {
		f.values = nil
		f.set = true
	}
	for _, p := range parts {
		f.values = append(f.values, strings.TrimSpace(p))
	}
	return nil
}

func applyM3JSONConfig(cfg *ServeConfig, jc *jsonServeConfig) {
	if jc.NDXIngressSocket != nil {
		cfg.NDXIngressSocket = strings.TrimSpace(*jc.NDXIngressSocket)
	}
	if jc.NDXIngressUID != nil {
		cfg.NDXIngressUIDs = append([]uint32(nil), (*jc.NDXIngressUID)...)
	}
	if jc.NDXIngressGID != nil {
		cfg.NDXIngressGIDs = append([]uint32(nil), (*jc.NDXIngressGID)...)
	}
	if jc.AllowPeer != nil {
		cfg.AllowPeers = append([]string(nil), (*jc.AllowPeer)...)
	}
}

func applyM3EnvConfig(cfg *ServeConfig, lookupEnv func(string) (string, bool)) error {
	get := func(key string) (string, bool) {
		v, ok := lookupEnv(key)
		if !ok {
			return "", false
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return "", false
		}
		return v, true
	}
	if v, ok := get("ALCHAT_NDX_INGRESS_SOCKET"); ok {
		cfg.NDXIngressSocket = v
	}
	if v, ok := get("ALCHAT_NDX_INGRESS_UID"); ok {
		uids, err := ParseUint32List(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_NDX_INGRESS_UID: %w", err)
		}
		cfg.NDXIngressUIDs = uids
	}
	if v, ok := get("ALCHAT_NDX_INGRESS_GID"); ok {
		gids, err := ParseUint32List(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_NDX_INGRESS_GID: %w", err)
		}
		cfg.NDXIngressGIDs = gids
	}
	if v, ok := get("ALCHAT_ALLOW_PEER"); ok {
		parts := strings.Split(v, ",")
		peers := make([]string, 0, len(parts))
		for _, p := range parts {
			peers = append(peers, strings.TrimSpace(p))
		}
		cfg.AllowPeers = peers
	}
	return nil
}

func applyM3CLIConfig(cfg *ServeConfig, set map[string]bool, v cliValues) {
	if set["ndx-ingress-socket"] {
		cfg.NDXIngressSocket = strings.TrimSpace(v.ndxIngressSocket)
	}
	if set["ndx-ingress-uid"] {
		cfg.NDXIngressUIDs = append([]uint32(nil), v.ndxIngressUID...)
	}
	if set["ndx-ingress-gid"] {
		cfg.NDXIngressGIDs = append([]uint32(nil), v.ndxIngressGID...)
	}
	if set["allow-peer"] {
		cfg.AllowPeers = append([]string(nil), v.allowPeer...)
	}
}

func (c *ServeConfig) validateM3Ingress(isWSL2 func() bool) error {
	if len(c.AllowPeers) > 0 {
		canonical := make([]string, 0, len(c.AllowPeers))
		for _, raw := range c.AllowPeers {
			id, err := pnx1.ParseDeviceID(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("invalid allow_peer %q: %w", raw, err)
			}
			canonical = append(canonical, id)
		}
		c.AllowPeers = canonical
	}
	if c.NDXIngressSocket != "" {
		cleanIngress, err := uds.ValidateSocketPath(c.NDXIngressSocket, isWSL2)
		if err != nil {
			return fmt.Errorf("invalid ndx_ingress_socket %q: %w", c.NDXIngressSocket, err)
		}
		c.NDXIngressSocket = cleanIngress
		if sameSocketPath(c.SocketPath, c.NDXIngressSocket) {
			return errors.New("ndx_ingress_socket must not equal primary socket path")
		}
		if c.HTTPSocket != "" && sameSocketPath(c.HTTPSocket, c.NDXIngressSocket) {
			return errors.New("ndx_ingress_socket must not equal http_socket path")
		}
		if len(c.NDXIngressUIDs) == 0 && len(c.NDXIngressGIDs) == 0 {
			return errors.New("ndx_ingress_socket requires at least one ndx_ingress_uid or ndx_ingress_gid")
		}
	}
	return nil
}
