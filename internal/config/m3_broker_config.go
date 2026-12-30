package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/uds"
)

// Default M3 ndx-netd capability service names (FR-26, FR-30).
const (
	DefaultNDXReadService  = "agent-live-read"
	DefaultNDXWriteService = "agent-live-write"
)

var (
	peerAliasRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	serviceTokenRE = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
)

type peerAliasListFlag struct {
	entries []string
}

func (f *peerAliasListFlag) String() string {
	return strings.Join(f.entries, ",")
}

func (f *peerAliasListFlag) Set(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("--peer-alias must be non-empty (expected alias=target)")
	}
	f.entries = append(f.entries, trimmed)
	return nil
}

// ValidatePeerAlias validates a peer alias key against the clean slug grammar.
func ValidatePeerAlias(alias string) error {
	if !peerAliasRE.MatchString(alias) {
		return fmt.Errorf("invalid peer alias %q (must match ^[a-z0-9][a-z0-9._-]{0,63}$)", alias)
	}
	return nil
}

// ValidatePeerTarget validates a peer target (either a canonical ndi: device ID
// or a clean non-empty FQDN / overlay name without control chars or whitespace).
func ValidatePeerTarget(target string) (string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", errors.New("peer target must be non-empty")
	}
	if hasControlOrSpace(trimmed) || strings.ContainsAny(trimmed, "/?#") {
		return "", fmt.Errorf("invalid peer target %q", target)
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "ndi:") {
		if _, err := brokerclient.ParseDeviceID(trimmed); err != nil {
			return "", fmt.Errorf("invalid ndi peer target %q: %w", target, err)
		}
		return trimmed, nil
	}
	if len(trimmed) > 253 {
		return "", fmt.Errorf("peer target %q exceeds 253 characters", target)
	}
	return trimmed, nil
}

// ValidateServiceName validates an ndx-ip capability service name.
func ValidateServiceName(name string) error {
	if !serviceTokenRE.MatchString(name) || len(name) > 128 {
		return fmt.Errorf("invalid ndx service name %q", name)
	}
	return nil
}

// ParsePeerAliasPairs parses comma-separated or repeated alias=target entries.
func ParsePeerAliasPairs(entries []string) (map[string]string, error) {
	out := make(map[string]string)
	for _, entry := range entries {
		for _, part := range strings.Split(entry, ",") {
			item := strings.TrimSpace(part)
			if item == "" {
				return nil, errors.New("empty peer alias entry")
			}
			alias, target, ok := strings.Cut(item, "=")
			if !ok {
				return nil, fmt.Errorf("invalid peer alias %q (expected alias=target)", item)
			}
			alias = strings.TrimSpace(alias)
			if err := ValidatePeerAlias(alias); err != nil {
				return nil, err
			}
			cleanTarget, err := ValidatePeerTarget(target)
			if err != nil {
				return nil, fmt.Errorf("peer %q: %w", alias, err)
			}
			out[alias] = cleanTarget
		}
	}
	return out, nil
}

func hasControlOrSpace(s string) bool {
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func applyM3BrokerJSONConfig(cfg *ServeConfig, jc *jsonServeConfig) error {
	if jc.NDXBrokerSocket != nil {
		cfg.NDXBrokerSocket = strings.TrimSpace(*jc.NDXBrokerSocket)
	}
	if jc.NDXReadService != nil && jc.NDXC1Service != nil {
		a := strings.TrimSpace(*jc.NDXReadService)
		b := strings.TrimSpace(*jc.NDXC1Service)
		if a != b {
			return errors.New("conflicting config: ndx_read_service and ndx_c1_service must match if both are set")
		}
	}
	if jc.NDXReadService != nil {
		cfg.NDXReadService = strings.TrimSpace(*jc.NDXReadService)
	} else if jc.NDXC1Service != nil {
		cfg.NDXReadService = strings.TrimSpace(*jc.NDXC1Service)
	}
	if jc.NDXWriteService != nil && jc.NDXC2Service != nil {
		a := strings.TrimSpace(*jc.NDXWriteService)
		b := strings.TrimSpace(*jc.NDXC2Service)
		if a != b {
			return errors.New("conflicting config: ndx_write_service and ndx_c2_service must match if both are set")
		}
	}
	if jc.NDXWriteService != nil {
		cfg.NDXWriteService = strings.TrimSpace(*jc.NDXWriteService)
	} else if jc.NDXC2Service != nil {
		cfg.NDXWriteService = strings.TrimSpace(*jc.NDXC2Service)
	}
	if jc.Peers != nil {
		peers := make(map[string]string, len(jc.Peers))
		for alias, target := range jc.Peers {
			if err := ValidatePeerAlias(alias); err != nil {
				return err
			}
			cleanTarget, err := ValidatePeerTarget(target)
			if err != nil {
				return fmt.Errorf("peers[%q]: %w", alias, err)
			}
			peers[alias] = cleanTarget
		}
		cfg.Peers = peers
	}
	return nil
}

func applyM3BrokerEnvConfig(cfg *ServeConfig, lookupEnv func(string) (string, bool)) error {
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
	if v, ok := get("ALCHAT_NDX_BROKER_SOCKET"); ok {
		cfg.NDXBrokerSocket = v
	}
	if v, ok := get("ALCHAT_NDX_READ_SERVICE"); ok {
		cfg.NDXReadService = v
	} else if v, ok := get("ALCHAT_NDX_C1_SERVICE"); ok {
		cfg.NDXReadService = v
	}
	if v, ok := get("ALCHAT_NDX_WRITE_SERVICE"); ok {
		cfg.NDXWriteService = v
	} else if v, ok := get("ALCHAT_NDX_C2_SERVICE"); ok {
		cfg.NDXWriteService = v
	}
	if v, ok := get("ALCHAT_PEERS"); ok {
		parsed, err := ParsePeerAliasPairs([]string{v})
		if err != nil {
			return fmt.Errorf("ALCHAT_PEERS: %w", err)
		}
		if cfg.Peers == nil {
			cfg.Peers = make(map[string]string, len(parsed))
		}
		for k, val := range parsed {
			cfg.Peers[k] = val
		}
	}
	return nil
}

func applyM3BrokerCLIConfig(cfg *ServeConfig, set map[string]bool, v cliValues) error {
	if set["ndx-broker-socket"] {
		cfg.NDXBrokerSocket = strings.TrimSpace(v.ndxBrokerSocket)
	}
	if set["ndx-read-service"] && set["ndx-c1-service"] && strings.TrimSpace(v.ndxReadService) != strings.TrimSpace(v.ndxC1Service) {
		return errors.New("conflicting flags: --ndx-read-service and --ndx-c1-service must match if both are set")
	}
	if set["ndx-read-service"] {
		cfg.NDXReadService = strings.TrimSpace(v.ndxReadService)
	} else if set["ndx-c1-service"] {
		cfg.NDXReadService = strings.TrimSpace(v.ndxC1Service)
	}
	if set["ndx-write-service"] && set["ndx-c2-service"] && strings.TrimSpace(v.ndxWriteService) != strings.TrimSpace(v.ndxC2Service) {
		return errors.New("conflicting flags: --ndx-write-service and --ndx-c2-service must match if both are set")
	}
	if set["ndx-write-service"] {
		cfg.NDXWriteService = strings.TrimSpace(v.ndxWriteService)
	} else if set["ndx-c2-service"] {
		cfg.NDXWriteService = strings.TrimSpace(v.ndxC2Service)
	}
	if set["peer-alias"] {
		parsed, err := ParsePeerAliasPairs(v.peerAliases)
		if err != nil {
			return fmt.Errorf("--peer-alias: %w", err)
		}
		if cfg.Peers == nil {
			cfg.Peers = make(map[string]string, len(parsed))
		}
		for k, val := range parsed {
			cfg.Peers[k] = val
		}
	}
	return nil
}

func (c *ServeConfig) validateM3Broker(isWSL2 func() bool) error {
	if c.NDXBrokerSocket != "" {
		cleanBroker, err := uds.ValidateSocketPath(c.NDXBrokerSocket, isWSL2)
		if err != nil {
			return fmt.Errorf("invalid ndx_broker_socket %q: %w", c.NDXBrokerSocket, err)
		}
		c.NDXBrokerSocket = cleanBroker
		if sameSocketPath(c.SocketPath, c.NDXBrokerSocket) {
			return errors.New("ndx_broker_socket must not equal primary socket path")
		}
		if c.HTTPSocket != "" && sameSocketPath(c.HTTPSocket, c.NDXBrokerSocket) {
			return errors.New("ndx_broker_socket must not equal http_socket path")
		}
	}
	if err := ValidateServiceName(c.NDXReadService); err != nil {
		return fmt.Errorf("invalid ndx_read_service: %w", err)
	}
	if err := ValidateServiceName(c.NDXWriteService); err != nil {
		return fmt.Errorf("invalid ndx_write_service: %w", err)
	}
	for alias, target := range c.Peers {
		if err := ValidatePeerAlias(alias); err != nil {
			return err
		}
		cleanTarget, err := ValidatePeerTarget(target)
		if err != nil {
			return fmt.Errorf("peers[%q]: %w", alias, err)
		}
		c.Peers[alias] = cleanTarget
	}
	return nil
}
