// Package config implements strict 4-tier configuration loading and validation
// for alchat serve (PRD OPS-02, Section 5, SEC-01):
//
//	CLI flags > ALCHAT_* environment variables > optional JSON config file > safe built-in defaults.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

// Default operational settings for alchat serve (OPS-01, OPS-02, OPS-03).
const (
	DefaultConfigFileName   = "config.json"
	DefaultSocketMode       = os.FileMode(0o600)
	DefaultLogFormat        = "text"
	DefaultLogLevel         = "info"
	DefaultDrainTimeout     = 2 * time.Second
	DefaultMinAutoMemoryLim = int64(128 * 1024 * 1024) // 128 MiB floor
	DefaultAuthModeRequired = "required"
	AuthModeInsecureNoAuth  = "insecure-no-auth"
)

// ServeConfig holds the fully resolved and validated configuration for alchat serve.
type ServeConfig struct {
	ConfigFile        string
	ConfigDir         string
	SocketPath        string
	SocketMode        os.FileMode
	GRPCListen        string
	HTTPListen        string
	HTTPSocket        string
	NDXIngressSocket  string
	NDXIngressUIDs    []uint32
	NDXIngressGIDs    []uint32
	AllowPeers        []string
	SharedGroup       bool
	AllowUIDs         []uint32
	AllowGIDs         []uint32
	AuthMode          string
	InsecureNoAuth    bool
	LogFormat         string
	LogLevel          string
	MaxConnections    int
	DrainTimeout      time.Duration
	MemoryLimitBytes  int64 // 0 means auto (respecting GOMEMLIMIT env)
	AuthNonceCacheMax int
	NDXBrokerSocket   string
	NDXReadService    string
	NDXWriteService   string
	Peers             map[string]string
	Hub               hub.Config
}

// LoadOptions injects environment/host dependencies for deterministic testing.
type LoadOptions struct {
	LookupEnv  func(string) (string, bool)
	HomeDir    func() (string, error)
	Geteuid    func() int
	IsWSL2     func() bool
	FlagOutput io.Writer
}

type jsonServeConfig struct {
	ConfigDir         *string           `json:"config_dir"`
	Socket            *string           `json:"socket"`
	SocketMode        *string           `json:"socket_mode"`
	GRPCListen        *string           `json:"grpc_listen"`
	HTTPListen        *string           `json:"http_listen"`
	HTTPSocket        *string           `json:"http_socket"`
	NDXIngressSocket  *string           `json:"ndx_ingress_socket"`
	NDXIngressUID     *flexUint32List   `json:"ndx_ingress_uid"`
	NDXIngressGID     *flexUint32List   `json:"ndx_ingress_gid"`
	AllowPeer         *[]string         `json:"allow_peer"`
	AllowUIDs         *[]uint32         `json:"allow_uids"`
	AllowGIDs         *[]uint32         `json:"allow_gids"`
	Auth              *string           `json:"auth"`
	InsecureNoAuth    *bool             `json:"insecure_no_auth"`
	LogFormat         *string           `json:"log_format"`
	LogLevel          *string           `json:"log_level"`
	MaxConnections    *int              `json:"max_connections"`
	DrainTimeout      *string           `json:"drain_timeout"`
	MemoryLimit       *string           `json:"memory_limit"`
	AuthNonceCacheMax *int              `json:"auth_nonce_cache_max"`
	NDXBrokerSocket   *string           `json:"ndx_broker_socket"`
	NDXReadService    *string           `json:"ndx_read_service"`
	NDXC1Service      *string           `json:"ndx_c1_service"`
	NDXWriteService   *string           `json:"ndx_write_service"`
	NDXC2Service      *string           `json:"ndx_c2_service"`
	Peers             map[string]string `json:"peers"`

	MaxRooms         *int    `json:"max_rooms"`
	MaxMsgsPerRoom   *int    `json:"max_msgs_per_room"`
	MaxMsgBytes      *int    `json:"max_msg_bytes"`
	MaxTotalBytes    *int    `json:"max_total_bytes"`
	RoomIdleTTL      *string `json:"room_idle_ttl"`
	OpIDLRUPerRoom   *int    `json:"op_id_lru_per_room"`
	MaxPeersPerRoom  *int    `json:"max_peers_per_room"`
	MaxNoteBytes     *int    `json:"max_note_bytes"`
	ResponseMaxBytes *int    `json:"response_max_bytes"`
	MaxLocalWait     *string `json:"max_local_wait"`
	WorkingLease     *string `json:"working_lease"`
	TimeoutGrace     *string `json:"timeout_grace"`
}

type uint32ListFlag struct {
	values []uint32
	set    bool
}

func (f *uint32ListFlag) String() string {
	parts := make([]string, len(f.values))
	for i, v := range f.values {
		parts[i] = strconv.FormatUint(uint64(v), 10)
	}
	return strings.Join(parts, ",")
}

func (f *uint32ListFlag) Set(raw string) error {
	parsed, err := ParseUint32List(raw)
	if err != nil {
		return err
	}
	if !f.set {
		f.values = nil
		f.set = true
	}
	f.values = append(f.values, parsed...)
	return nil
}

// DefaultServeConfig returns safe built-in defaults matching PRD Section 5 and SEC-01.
func DefaultServeConfig(opts LoadOptions) (*ServeConfig, error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	getenv := func(k string) string {
		v, _ := lookupEnv(k)
		return v
	}
	configDir, err := auth.ResolveConfigDir("", getenv, opts.HomeDir)
	if err != nil {
		return nil, err
	}
	sockPath, err := uds.DefaultSocketPath(uds.DefaultPathOptions{
		Getenv:  getenv,
		Geteuid: opts.Geteuid,
		IsWSL2:  opts.IsWSL2,
	})
	if err != nil {
		return nil, err
	}
	return &ServeConfig{
		ConfigDir:         configDir,
		SocketPath:        sockPath,
		SocketMode:        DefaultSocketMode,
		SharedGroup:       false,
		AuthMode:          DefaultAuthModeRequired,
		InsecureNoAuth:    false,
		LogFormat:         DefaultLogFormat,
		LogLevel:          DefaultLogLevel,
		MaxConnections:    grpcserver.DefaultMaxConnections,
		DrainTimeout:      DefaultDrainTimeout,
		MemoryLimitBytes:  0,
		AuthNonceCacheMax: auth.DefaultNonceCacheMax,
		NDXReadService:    DefaultNDXReadService,
		NDXWriteService:   DefaultNDXWriteService,
		Hub:               hub.DefaultConfig(),
	}, nil
}

// LoadServeConfig resolves serve configuration strictly in precedence order:
// CLI flags > ALCHAT_* environment variables > optional JSON config file > safe defaults.
func LoadServeConfig(args []string, opts LoadOptions) (*ServeConfig, error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	getenv := func(k string) string {
		v, _ := lookupEnv(k)
		return v
	}
	flagOut := opts.FlagOutput
	if flagOut == nil {
		flagOut = io.Discard
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		cliConfigPath        string
		cliConfigDir         string
		cliSocket            string
		cliSocketMode        string
		cliGRPCListen        string
		cliHTTPListen        string
		cliHTTPSocket        string
		cliNDXIngressSocket  string
		cliNDXIngressUID     uint32ListFlag
		cliNDXIngressGID     uint32ListFlag
		cliAllowPeer         stringListFlag
		cliAllowUID          uint32ListFlag
		cliAllowGID          uint32ListFlag
		cliAuth              string
		cliInsecureNoAuth    bool
		cliLogFormat         string
		cliLogLevel          string
		cliMaxConnections    int
		cliDrainTimeout      string
		cliMemoryLimit       string
		cliAuthNonceCacheMax int
		cliMaxRooms          int
		cliMaxMsgsPerRoom    int
		cliMaxMsgBytes       int
		cliMaxTotalBytes     int
		cliRoomIdleTTL       string
		cliOpIDLRUPerRoom    int
		cliMaxPeersPerRoom   int
		cliMaxNoteBytes      int
		cliResponseMaxBytes  int
		cliMaxLocalWait      string
		cliWorkingLease      string
		cliTimeoutGrace      string
		cliNDXBrokerSocket   string
		cliNDXReadService    string
		cliNDXC1Service      string
		cliNDXWriteService   string
		cliNDXC2Service      string
		cliPeerAliases       peerAliasListFlag
	)

	fs.StringVar(&cliConfigPath, "config", "", "Path to optional strict JSON config file")
	fs.StringVar(&cliConfigDir, "config-dir", "", "Config/keystore directory containing authorized_keys.json")
	fs.StringVar(&cliSocket, "socket", "", "AF_UNIX socket path (< 104 bytes)")
	fs.StringVar(&cliSocketMode, "socket-mode", "", "AF_UNIX socket file mode: 0600 (default) or 0660 (shared-group)")
	fs.StringVar(&cliGRPCListen, "grpc-listen", "", "Optional fail-closed loopback TCP gRPC listen address (e.g. 127.0.0.1:18788 or [::1]:18788)")
	fs.StringVar(&cliHTTPListen, "http-listen", "", "Optional fail-closed loopback TCP HTTP/1.1 + SSE listen address (e.g. 127.0.0.1:18789)")
	fs.StringVar(&cliHTTPSocket, "http-socket", "", "Optional hardened AF_UNIX HTTP/1.1 + SSE socket path (< 104 bytes)")
	fs.StringVar(&cliNDXIngressSocket, "ndx-ingress-socket", "", "Optional isolated AF_UNIX PNX1 ingress socket path (< 104 bytes)")
	fs.Var(&cliNDXIngressUID, "ndx-ingress-uid", "Allowed peer UID(s) for --ndx-ingress-socket, comma-separated or repeatable")
	fs.Var(&cliNDXIngressGID, "ndx-ingress-gid", "Allowed peer GID(s) for --ndx-ingress-socket, comma-separated or repeatable")
	fs.Var(&cliAllowPeer, "allow-peer", "Allowed canonical ndi: device ID(s) for --ndx-ingress-socket, comma-separated or repeatable")
	fs.Var(&cliAllowUID, "allow-uid", "Allowed peer UID(s), comma-separated or repeatable")
	fs.Var(&cliAllowGID, "allow-gid", "Allowed peer GID(s), comma-separated or repeatable")
	fs.StringVar(&cliAuth, "auth", DefaultAuthModeRequired, "Authentication mode (required)")
	fs.BoolVar(&cliInsecureNoAuth, "insecure-no-auth", false, "Explicitly disable default-ON Ed25519 authentication (logs WARN)")
	fs.StringVar(&cliLogFormat, "log-format", DefaultLogFormat, "Structured log format: text or json")
	fs.StringVar(&cliLogLevel, "log-level", DefaultLogLevel, "Log level: debug, info, warn, or error")
	fs.IntVar(&cliMaxConnections, "max-connections", grpcserver.DefaultMaxConnections, "Maximum concurrent connections")
	fs.StringVar(&cliDrainTimeout, "drain-timeout", DefaultDrainTimeout.String(), "Graceful shutdown drain timeout")
	fs.StringVar(&cliMemoryLimit, "memory-limit", "", "Go runtime memory limit (e.g. 128MiB, 256MB)")
	fs.IntVar(&cliAuthNonceCacheMax, "auth-nonce-cache-max", auth.DefaultNonceCacheMax, "Maximum Ed25519 replay cache entries")
	fs.IntVar(&cliMaxRooms, "max-rooms", hub.DefaultMaxRooms, "Maximum active rooms")
	fs.IntVar(&cliMaxMsgsPerRoom, "max-msgs-per-room", hub.DefaultMaxMsgsPerRoom, "Maximum buffered messages per room")
	fs.IntVar(&cliMaxMsgBytes, "max-msg-bytes", hub.DefaultMaxMsgBytes, "Maximum UTF-8 message bytes (hard cap 32768)")
	fs.IntVar(&cliMaxTotalBytes, "max-total-bytes", hub.DefaultMaxTotalBytes, "Maximum global buffered bytes across rooms")
	fs.StringVar(&cliRoomIdleTTL, "room-idle-ttl", hub.DefaultRoomIdleTTL.String(), "Idle room expiration TTL")
	fs.IntVar(&cliOpIDLRUPerRoom, "op-id-lru-per-room", hub.DefaultOpIDLRUPerRoom, "Per-room op_id deduplication LRU capacity")
	fs.IntVar(&cliMaxPeersPerRoom, "max-peers-per-room", hub.DefaultMaxPeersPerRoom, "Maximum active peers per room")
	fs.IntVar(&cliMaxNoteBytes, "max-note-bytes", hub.DefaultMaxNoteBytes, "Maximum presence note byte length")
	fs.IntVar(&cliResponseMaxBytes, "response-max-bytes", hub.DefaultResponseMaxBytes, "Soft response batch byte budget")
	fs.StringVar(&cliMaxLocalWait, "max-local-wait", hub.DefaultMaxLocalWait.String(), "Maximum local blocking Wait duration")
	fs.StringVar(&cliWorkingLease, "working-lease", hub.DefaultWorkingLease.String(), "Working presence lease TTL (hard cap 300s)")
	fs.StringVar(&cliTimeoutGrace, "timeout-grace", hub.DefaultTimeoutGrace.String(), "Reconnecting presence grace after clean timeout")
	fs.StringVar(&cliNDXBrokerSocket, "ndx-broker-socket", "", "Optional ndx-netd /broker/v1/* AF_UNIX socket path for --peer proxy (M3)")
	fs.StringVar(&cliNDXReadService, "ndx-read-service", DefaultNDXReadService, "ndx-ip C1 read capability service name (M3)")
	fs.StringVar(&cliNDXC1Service, "ndx-c1-service", DefaultNDXReadService, "Alias for --ndx-read-service (M3)")
	fs.StringVar(&cliNDXWriteService, "ndx-write-service", DefaultNDXWriteService, "ndx-ip C2 write capability service name (M3)")
	fs.StringVar(&cliNDXC2Service, "ndx-c2-service", DefaultNDXWriteService, "Alias for --ndx-write-service (M3)")
	fs.Var(&cliPeerAliases, "peer-alias", "Peer alias mapping alias=target (repeatable, M3)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(flagOut)
			if fs.Usage != nil {
				fs.Usage()
			}
		}
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional argument(s) for serve (%d)", fs.NArg())
	}

	cliSet := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		cliSet[f.Name] = true
	})

	// Reject directly conflicting CLI auth flags (case-insensitive to match applyAuthString).
	if cliSet["auth"] && cliSet["insecure-no-auth"] && cliInsecureNoAuth && strings.EqualFold(strings.TrimSpace(cliAuth), DefaultAuthModeRequired) {
		return nil, errors.New("conflicting flags: --auth=required cannot be combined with --insecure-no-auth")
	}

	// Reject explicit empty/whitespace --config-dir BEFORE default config.json
	// discovery or filepath.Clean("") coercion to ".".
	resolvedConfigDirOverride := ""
	if cliSet["config-dir"] {
		trimmed := strings.TrimSpace(cliConfigDir)
		if trimmed == "" {
			return nil, errors.New("--config-dir must be non-empty")
		}
		resolvedConfigDirOverride = trimmed
	}

	// Layer 0: safe built-in defaults.
	cfg, err := DefaultServeConfig(opts)
	if err != nil {
		return nil, err
	}

	// Determine config_dir before resolving optional default config.json path.
	resolvedConfigDir, err := auth.ResolveConfigDir(resolvedConfigDirOverride, getenv, opts.HomeDir)
	if err != nil {
		return nil, err
	}
	cfg.ConfigDir = resolvedConfigDir

	// Determine JSON config file path (CLI --config > ALCHAT_CONFIG > optional <config_dir>/config.json).
	explicitConfigPath := ""
	if cliSet["config"] {
		explicitConfigPath = strings.TrimSpace(cliConfigPath)
		if explicitConfigPath == "" {
			return nil, errors.New("--config path must be non-empty")
		}
	} else if envCfg, ok := lookupEnv("ALCHAT_CONFIG"); ok && strings.TrimSpace(envCfg) != "" {
		explicitConfigPath = strings.TrimSpace(envCfg)
	}

	var configFileToLoad string
	if explicitConfigPath != "" {
		configFileToLoad = filepath.Clean(explicitConfigPath)
		if _, err := os.Stat(configFileToLoad); err != nil {
			return nil, fmt.Errorf("explicit config file %q: %w", configFileToLoad, err)
		}
	} else {
		candidate := filepath.Join(cfg.ConfigDir, DefaultConfigFileName)
		if _, err := os.Stat(candidate); err == nil {
			configFileToLoad = candidate
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat default config file %q: %w", candidate, err)
		}
	}

	// Layer 1: optional strict JSON config file.
	if configFileToLoad != "" {
		jc, err := loadJSONConfigFile(configFileToLoad)
		if err != nil {
			return nil, err
		}
		cfg.ConfigFile = configFileToLoad
		if err := applyJSONConfig(cfg, jc); err != nil {
			return nil, fmt.Errorf("config file %q: %w", configFileToLoad, err)
		}
	}

	// Layer 2: ALCHAT_* environment variables.
	if err := applyEnvConfig(cfg, lookupEnv); err != nil {
		return nil, err
	}

	// Layer 3: explicit CLI flags (highest precedence).
	if err := applyCLIConfig(cfg, cliSet, cliValues{
		configDir:         cliConfigDir,
		socket:            cliSocket,
		socketMode:        cliSocketMode,
		grpcListen:        cliGRPCListen,
		httpListen:        cliHTTPListen,
		httpSocket:        cliHTTPSocket,
		ndxIngressSocket:  cliNDXIngressSocket,
		ndxIngressUID:     cliNDXIngressUID.values,
		ndxIngressGID:     cliNDXIngressGID.values,
		allowPeer:         cliAllowPeer.values,
		allowUID:          cliAllowUID.values,
		allowGID:          cliAllowGID.values,
		auth:              cliAuth,
		insecureNoAuth:    cliInsecureNoAuth,
		logFormat:         cliLogFormat,
		logLevel:          cliLogLevel,
		maxConnections:    cliMaxConnections,
		drainTimeout:      cliDrainTimeout,
		memoryLimit:       cliMemoryLimit,
		authNonceCacheMax: cliAuthNonceCacheMax,
		maxRooms:          cliMaxRooms,
		maxMsgsPerRoom:    cliMaxMsgsPerRoom,
		maxMsgBytes:       cliMaxMsgBytes,
		maxTotalBytes:     cliMaxTotalBytes,
		roomIdleTTL:       cliRoomIdleTTL,
		opIDLRUPerRoom:    cliOpIDLRUPerRoom,
		maxPeersPerRoom:   cliMaxPeersPerRoom,
		maxNoteBytes:      cliMaxNoteBytes,
		responseMaxBytes:  cliResponseMaxBytes,
		maxLocalWait:      cliMaxLocalWait,
		workingLease:      cliWorkingLease,
		timeoutGrace:      cliTimeoutGrace,
		ndxBrokerSocket:   cliNDXBrokerSocket,
		ndxReadService:    cliNDXReadService,
		ndxC1Service:      cliNDXC1Service,
		ndxWriteService:   cliNDXWriteService,
		ndxC2Service:      cliNDXC2Service,
		peerAliases:       cliPeerAliases.entries,
	}); err != nil {
		return nil, err
	}

	if err := cfg.Validate(opts.IsWSL2); err != nil {
		return nil, err
	}
	return cfg, nil
}

func loadJSONConfigFile(path string) (*jsonServeConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	var jc jsonServeConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&jc); err != nil {
		return nil, fmt.Errorf("parse config file %q: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config file %q: unexpected trailing content", path)
	}
	return &jc, nil
}

func applyJSONConfig(cfg *ServeConfig, jc *jsonServeConfig) error {
	if jc.ConfigDir != nil {
		trimmed := strings.TrimSpace(*jc.ConfigDir)
		if trimmed == "" {
			return errors.New("config_dir must be non-empty")
		}
		cfg.ConfigDir = filepath.Clean(trimmed)
	}
	if jc.Socket != nil {
		trimmed := strings.TrimSpace(*jc.Socket)
		if trimmed == "" {
			return errors.New("socket must be non-empty")
		}
		cfg.SocketPath = trimmed
	}
	if jc.SocketMode != nil {
		m, err := ParseSocketMode(*jc.SocketMode)
		if err != nil {
			return err
		}
		cfg.SocketMode = m
		cfg.SharedGroup = m == 0o660
	}
	if jc.AllowUIDs != nil {
		cfg.AllowUIDs = append([]uint32(nil), (*jc.AllowUIDs)...)
	}
	if jc.AllowGIDs != nil {
		cfg.AllowGIDs = append([]uint32(nil), (*jc.AllowGIDs)...)
	}
	if jc.Auth != nil && jc.InsecureNoAuth != nil && *jc.InsecureNoAuth && strings.EqualFold(strings.TrimSpace(*jc.Auth), DefaultAuthModeRequired) {
		return errors.New("conflicting config: auth=required cannot be combined with insecure_no_auth=true")
	}
	if jc.Auth != nil {
		if err := applyAuthString(cfg, *jc.Auth); err != nil {
			return err
		}
	}
	if jc.InsecureNoAuth != nil {
		cfg.InsecureNoAuth = *jc.InsecureNoAuth
		if cfg.InsecureNoAuth {
			cfg.AuthMode = AuthModeInsecureNoAuth
		} else {
			cfg.AuthMode = DefaultAuthModeRequired
		}
	}
	if jc.LogFormat != nil {
		cfg.LogFormat = strings.ToLower(strings.TrimSpace(*jc.LogFormat))
	}
	if jc.LogLevel != nil {
		cfg.LogLevel = strings.ToLower(strings.TrimSpace(*jc.LogLevel))
	}
	if jc.MaxConnections != nil {
		cfg.MaxConnections = *jc.MaxConnections
	}
	if jc.DrainTimeout != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*jc.DrainTimeout))
		if err != nil {
			return fmt.Errorf("invalid drain_timeout %q: %w", *jc.DrainTimeout, err)
		}
		cfg.DrainTimeout = d
	}
	if jc.MemoryLimit != nil {
		b, err := ParseByteSize(*jc.MemoryLimit)
		if err != nil {
			return fmt.Errorf("invalid memory_limit: %w", err)
		}
		cfg.MemoryLimitBytes = b
	}
	if jc.AuthNonceCacheMax != nil {
		cfg.AuthNonceCacheMax = *jc.AuthNonceCacheMax
	}
	if jc.MaxRooms != nil {
		cfg.Hub.MaxRooms = *jc.MaxRooms
	}
	if jc.MaxMsgsPerRoom != nil {
		cfg.Hub.MaxMsgsPerRoom = *jc.MaxMsgsPerRoom
	}
	if jc.MaxMsgBytes != nil {
		cfg.Hub.MaxMsgBytes = *jc.MaxMsgBytes
	}
	if jc.MaxTotalBytes != nil {
		cfg.Hub.MaxTotalBytes = *jc.MaxTotalBytes
	}
	if jc.RoomIdleTTL != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*jc.RoomIdleTTL))
		if err != nil {
			return fmt.Errorf("invalid room_idle_ttl %q: %w", *jc.RoomIdleTTL, err)
		}
		cfg.Hub.RoomIdleTTL = d
	}
	if jc.OpIDLRUPerRoom != nil {
		cfg.Hub.OpIDLRUPerRoom = *jc.OpIDLRUPerRoom
	}
	if jc.MaxPeersPerRoom != nil {
		cfg.Hub.MaxPeersPerRoom = *jc.MaxPeersPerRoom
	}
	if jc.MaxNoteBytes != nil {
		cfg.Hub.MaxNoteBytes = *jc.MaxNoteBytes
	}
	if jc.ResponseMaxBytes != nil {
		cfg.Hub.ResponseMaxBytes = *jc.ResponseMaxBytes
	}
	if jc.MaxLocalWait != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*jc.MaxLocalWait))
		if err != nil {
			return fmt.Errorf("invalid max_local_wait %q: %w", *jc.MaxLocalWait, err)
		}
		cfg.Hub.MaxLocalWait = d
	}
	if jc.WorkingLease != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*jc.WorkingLease))
		if err != nil {
			return fmt.Errorf("invalid working_lease %q: %w", *jc.WorkingLease, err)
		}
		cfg.Hub.WorkingLease = d
	}
	if jc.TimeoutGrace != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*jc.TimeoutGrace))
		if err != nil {
			return fmt.Errorf("invalid timeout_grace %q: %w", *jc.TimeoutGrace, err)
		}
		cfg.Hub.TimeoutGrace = d
	}
	applyM2JSONConfig(cfg, jc)
	applyM3JSONConfig(cfg, jc)
	if err := applyM3BrokerJSONConfig(cfg, jc); err != nil {
		return err
	}
	return nil
}

func applyEnvConfig(cfg *ServeConfig, lookupEnv func(string) (string, bool)) error {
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

	if v, ok := get("ALCHAT_CONFIG_DIR"); ok {
		cfg.ConfigDir = filepath.Clean(v)
	}
	if v, ok := get("ALCHAT_SOCKET"); ok {
		cfg.SocketPath = v
	}
	if v, ok := get("ALCHAT_SOCKET_MODE"); ok {
		m, err := ParseSocketMode(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_SOCKET_MODE: %w", err)
		}
		cfg.SocketMode = m
		cfg.SharedGroup = m == 0o660
	}
	if v, ok := get("ALCHAT_ALLOW_UID"); ok {
		uids, err := ParseUint32List(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_ALLOW_UID: %w", err)
		}
		cfg.AllowUIDs = uids
	}
	if v, ok := get("ALCHAT_ALLOW_GID"); ok {
		gids, err := ParseUint32List(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_ALLOW_GID: %w", err)
		}
		cfg.AllowGIDs = gids
	}
	authEnv, hasAuthEnv := get("ALCHAT_AUTH")
	insecEnv, hasInsecEnv := get("ALCHAT_INSECURE_NO_AUTH")
	if hasAuthEnv && hasInsecEnv {
		if b, err := strconv.ParseBool(insecEnv); err == nil && b && strings.EqualFold(authEnv, DefaultAuthModeRequired) {
			return errors.New("conflicting env: ALCHAT_AUTH=required cannot be combined with ALCHAT_INSECURE_NO_AUTH=true")
		}
	}
	if hasAuthEnv {
		if err := applyAuthString(cfg, authEnv); err != nil {
			return fmt.Errorf("ALCHAT_AUTH: %w", err)
		}
	}
	if hasInsecEnv {
		b, err := strconv.ParseBool(insecEnv)
		if err != nil {
			return fmt.Errorf("ALCHAT_INSECURE_NO_AUTH: invalid boolean %q", insecEnv)
		}
		cfg.InsecureNoAuth = b
		if b {
			cfg.AuthMode = AuthModeInsecureNoAuth
		} else {
			cfg.AuthMode = DefaultAuthModeRequired
		}
	}
	if v, ok := get("ALCHAT_LOG_FORMAT"); ok {
		cfg.LogFormat = strings.ToLower(v)
	}
	if v, ok := get("ALCHAT_LOG_LEVEL"); ok {
		cfg.LogLevel = strings.ToLower(v)
	}
	if v, ok := get("ALCHAT_MAX_CONNECTIONS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_CONNECTIONS: invalid int %q", v)
		}
		cfg.MaxConnections = n
	}
	if v, ok := get("ALCHAT_DRAIN_TIMEOUT"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_DRAIN_TIMEOUT: invalid duration %q", v)
		}
		cfg.DrainTimeout = d
	}
	if v, ok := get("ALCHAT_MEMORY_LIMIT"); ok {
		b, err := ParseByteSize(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MEMORY_LIMIT: %w", err)
		}
		cfg.MemoryLimitBytes = b
	}
	if v, ok := get("ALCHAT_AUTH_NONCE_CACHE_MAX"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_AUTH_NONCE_CACHE_MAX: invalid int %q", v)
		}
		cfg.AuthNonceCacheMax = n
	}
	if v, ok := get("ALCHAT_MAX_ROOMS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_ROOMS: invalid int %q", v)
		}
		cfg.Hub.MaxRooms = n
	}
	if v, ok := get("ALCHAT_MAX_MSGS_PER_ROOM"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_MSGS_PER_ROOM: invalid int %q", v)
		}
		cfg.Hub.MaxMsgsPerRoom = n
	}
	if v, ok := get("ALCHAT_MAX_MSG_BYTES"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_MSG_BYTES: invalid int %q", v)
		}
		cfg.Hub.MaxMsgBytes = n
	}
	if v, ok := get("ALCHAT_MAX_TOTAL_BYTES"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_TOTAL_BYTES: invalid int %q", v)
		}
		cfg.Hub.MaxTotalBytes = n
	}
	if v, ok := get("ALCHAT_ROOM_IDLE_TTL"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_ROOM_IDLE_TTL: invalid duration %q", v)
		}
		cfg.Hub.RoomIdleTTL = d
	}
	if v, ok := get("ALCHAT_OP_ID_LRU_PER_ROOM"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_OP_ID_LRU_PER_ROOM: invalid int %q", v)
		}
		cfg.Hub.OpIDLRUPerRoom = n
	}
	if v, ok := get("ALCHAT_MAX_PEERS_PER_ROOM"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_PEERS_PER_ROOM: invalid int %q", v)
		}
		cfg.Hub.MaxPeersPerRoom = n
	}
	if v, ok := get("ALCHAT_MAX_NOTE_BYTES"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_NOTE_BYTES: invalid int %q", v)
		}
		cfg.Hub.MaxNoteBytes = n
	}
	if v, ok := get("ALCHAT_RESPONSE_MAX_BYTES"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_RESPONSE_MAX_BYTES: invalid int %q", v)
		}
		cfg.Hub.ResponseMaxBytes = n
	}
	if v, ok := get("ALCHAT_MAX_LOCAL_WAIT"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_MAX_LOCAL_WAIT: invalid duration %q", v)
		}
		cfg.Hub.MaxLocalWait = d
	}
	if v, ok := get("ALCHAT_WORKING_LEASE"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_WORKING_LEASE: invalid duration %q", v)
		}
		cfg.Hub.WorkingLease = d
	}
	if v, ok := get("ALCHAT_TIMEOUT_GRACE"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("ALCHAT_TIMEOUT_GRACE: invalid duration %q", v)
		}
		cfg.Hub.TimeoutGrace = d
	}
	applyM2EnvConfig(cfg, lookupEnv)
	if err := applyM3EnvConfig(cfg, lookupEnv); err != nil {
		return err
	}
	if err := applyM3BrokerEnvConfig(cfg, lookupEnv); err != nil {
		return err
	}
	return nil
}

type cliValues struct {
	configDir         string
	socket            string
	socketMode        string
	grpcListen        string
	httpListen        string
	httpSocket        string
	ndxIngressSocket  string
	ndxIngressUID     []uint32
	ndxIngressGID     []uint32
	allowPeer         []string
	allowUID          []uint32
	allowGID          []uint32
	auth              string
	insecureNoAuth    bool
	logFormat         string
	logLevel          string
	maxConnections    int
	drainTimeout      string
	memoryLimit       string
	authNonceCacheMax int
	maxRooms          int
	maxMsgsPerRoom    int
	maxMsgBytes       int
	maxTotalBytes     int
	roomIdleTTL       string
	opIDLRUPerRoom    int
	maxPeersPerRoom   int
	maxNoteBytes      int
	responseMaxBytes  int
	maxLocalWait      string
	workingLease      string
	timeoutGrace      string
	ndxBrokerSocket   string
	ndxReadService    string
	ndxC1Service      string
	ndxWriteService   string
	ndxC2Service      string
	peerAliases       []string
}

func applyCLIConfig(cfg *ServeConfig, set map[string]bool, v cliValues) error {
	if set["config-dir"] {
		trimmed := strings.TrimSpace(v.configDir)
		if trimmed == "" {
			return errors.New("--config-dir must be non-empty")
		}
		cfg.ConfigDir = filepath.Clean(trimmed)
	}
	if set["socket"] {
		trimmed := strings.TrimSpace(v.socket)
		if trimmed == "" {
			return errors.New("--socket must be non-empty")
		}
		cfg.SocketPath = trimmed
	}
	if set["socket-mode"] {
		m, err := ParseSocketMode(v.socketMode)
		if err != nil {
			return fmt.Errorf("--socket-mode: %w", err)
		}
		cfg.SocketMode = m
		cfg.SharedGroup = m == 0o660
	}
	if set["allow-uid"] {
		cfg.AllowUIDs = append([]uint32(nil), v.allowUID...)
	}
	if set["allow-gid"] {
		cfg.AllowGIDs = append([]uint32(nil), v.allowGID...)
	}
	if set["auth"] {
		if err := applyAuthString(cfg, v.auth); err != nil {
			return fmt.Errorf("--auth: %w", err)
		}
	}
	if set["insecure-no-auth"] {
		cfg.InsecureNoAuth = v.insecureNoAuth
		if v.insecureNoAuth {
			cfg.AuthMode = AuthModeInsecureNoAuth
		} else {
			cfg.AuthMode = DefaultAuthModeRequired
		}
	}
	if set["log-format"] {
		cfg.LogFormat = strings.ToLower(strings.TrimSpace(v.logFormat))
	}
	if set["log-level"] {
		cfg.LogLevel = strings.ToLower(strings.TrimSpace(v.logLevel))
	}
	if set["max-connections"] {
		cfg.MaxConnections = v.maxConnections
	}
	if set["drain-timeout"] {
		d, err := time.ParseDuration(strings.TrimSpace(v.drainTimeout))
		if err != nil {
			return fmt.Errorf("--drain-timeout: invalid duration %q", v.drainTimeout)
		}
		cfg.DrainTimeout = d
	}
	if set["memory-limit"] {
		b, err := ParseByteSize(v.memoryLimit)
		if err != nil {
			return fmt.Errorf("--memory-limit: %w", err)
		}
		cfg.MemoryLimitBytes = b
	}
	if set["auth-nonce-cache-max"] {
		cfg.AuthNonceCacheMax = v.authNonceCacheMax
	}
	if set["max-rooms"] {
		cfg.Hub.MaxRooms = v.maxRooms
	}
	if set["max-msgs-per-room"] {
		cfg.Hub.MaxMsgsPerRoom = v.maxMsgsPerRoom
	}
	if set["max-msg-bytes"] {
		cfg.Hub.MaxMsgBytes = v.maxMsgBytes
	}
	if set["max-total-bytes"] {
		cfg.Hub.MaxTotalBytes = v.maxTotalBytes
	}
	if set["room-idle-ttl"] {
		d, err := time.ParseDuration(strings.TrimSpace(v.roomIdleTTL))
		if err != nil {
			return fmt.Errorf("--room-idle-ttl: invalid duration %q", v.roomIdleTTL)
		}
		cfg.Hub.RoomIdleTTL = d
	}
	if set["op-id-lru-per-room"] {
		cfg.Hub.OpIDLRUPerRoom = v.opIDLRUPerRoom
	}
	if set["max-peers-per-room"] {
		cfg.Hub.MaxPeersPerRoom = v.maxPeersPerRoom
	}
	if set["max-note-bytes"] {
		cfg.Hub.MaxNoteBytes = v.maxNoteBytes
	}
	if set["response-max-bytes"] {
		cfg.Hub.ResponseMaxBytes = v.responseMaxBytes
	}
	if set["max-local-wait"] {
		d, err := time.ParseDuration(strings.TrimSpace(v.maxLocalWait))
		if err != nil {
			return fmt.Errorf("--max-local-wait: invalid duration %q", v.maxLocalWait)
		}
		cfg.Hub.MaxLocalWait = d
	}
	if set["working-lease"] {
		d, err := time.ParseDuration(strings.TrimSpace(v.workingLease))
		if err != nil {
			return fmt.Errorf("--working-lease: invalid duration %q", v.workingLease)
		}
		cfg.Hub.WorkingLease = d
	}
	if set["timeout-grace"] {
		d, err := time.ParseDuration(strings.TrimSpace(v.timeoutGrace))
		if err != nil {
			return fmt.Errorf("--timeout-grace: invalid duration %q", v.timeoutGrace)
		}
		cfg.Hub.TimeoutGrace = d
	}
	applyM2CLIConfig(cfg, set, v)
	applyM3CLIConfig(cfg, set, v)
	if err := applyM3BrokerCLIConfig(cfg, set, v); err != nil {
		return err
	}
	return nil
}

func applyAuthString(cfg *ServeConfig, raw string) error {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode != DefaultAuthModeRequired {
		return fmt.Errorf("unsupported auth mode %q (must be %q; to disable auth explicitly pass --insecure-no-auth)", raw, DefaultAuthModeRequired)
	}
	cfg.AuthMode = DefaultAuthModeRequired
	cfg.InsecureNoAuth = false
	return nil
}

// Validate enforces fail-closed invariants across all resolved settings.
func (c *ServeConfig) Validate(isWSL2 func() bool) error {
	if strings.TrimSpace(c.ConfigDir) == "" {
		return errors.New("config_dir must be non-empty")
	}
	cleanSock, err := uds.ValidateSocketPath(c.SocketPath, isWSL2)
	if err != nil {
		return err
	}
	c.SocketPath = cleanSock

	if c.SocketMode != 0o600 && c.SocketMode != 0o660 {
		return fmt.Errorf("socket_mode %04o not allowed (must be 0600 or 0660)", c.SocketMode)
	}
	c.SharedGroup = c.SocketMode == 0o660

	switch c.LogFormat {
	case "text", "json":
	default:
		return fmt.Errorf("invalid log_format %q (must be text or json)", c.LogFormat)
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log_level %q (must be debug, info, warn, or error)", c.LogLevel)
	}

	if c.MaxConnections < 1 {
		return fmt.Errorf("max_connections must be >= 1, got %d", c.MaxConnections)
	}
	if c.DrainTimeout <= 0 {
		return fmt.Errorf("drain_timeout must be > 0, got %s", c.DrainTimeout)
	}
	if c.MemoryLimitBytes < 0 {
		return fmt.Errorf("memory_limit must be >= 0, got %d", c.MemoryLimitBytes)
	}
	if c.AuthNonceCacheMax < 1 {
		return fmt.Errorf("auth_nonce_cache_max must be >= 1, got %d", c.AuthNonceCacheMax)
	}

	// Validate Hub bounds strictly (mirrors PRD Section 5 hard caps).
	if c.Hub.MaxRooms < 1 || c.Hub.MaxMsgsPerRoom < 1 || c.Hub.MaxMsgBytes < 1 ||
		c.Hub.MaxTotalBytes < 1 || c.Hub.RoomIdleTTL <= 0 || c.Hub.OpIDLRUPerRoom < 1 ||
		c.Hub.MaxPeersPerRoom < 1 || c.Hub.MaxNoteBytes < 1 || c.Hub.ResponseMaxBytes < 1 ||
		c.Hub.MaxLocalWait <= 0 || c.Hub.WorkingLease <= 0 || c.Hub.TimeoutGrace <= 0 {
		return errors.New("all hub resource bounds must be positive")
	}
	if c.Hub.MaxMsgBytes > hub.HardMaxMsgBytes {
		return fmt.Errorf("max_msg_bytes %d exceeds hard ceiling %d", c.Hub.MaxMsgBytes, hub.HardMaxMsgBytes)
	}
	if c.Hub.WorkingLease > hub.HardMaxWorkingLease {
		return fmt.Errorf("working_lease %s exceeds hard ceiling %s", c.Hub.WorkingLease, hub.HardMaxWorkingLease)
	}
	if err := c.validateM2Transports(isWSL2); err != nil {
		return err
	}
	if err := c.validateM3Ingress(isWSL2); err != nil {
		return err
	}
	return c.validateM3Broker(isWSL2)
}

// EffectiveMemoryLimit returns (limitBytes, shouldApply) for debug.SetMemoryLimit.
// Explicit --memory-limit / ALCHAT_MEMORY_LIMIT / config always applies; an
// existing GOMEMLIMIT env var is respected without clobbering when memory_limit
// is unset; otherwise a safe default relative to max_total_bytes is applied.
func EffectiveMemoryLimit(cfg *ServeConfig, lookupEnv func(string) (string, bool)) (int64, bool) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if cfg.MemoryLimitBytes > 0 {
		return cfg.MemoryLimitBytes, true
	}
	if raw, ok := lookupEnv("GOMEMLIMIT"); ok && strings.TrimSpace(raw) != "" {
		return 0, false
	}
	limit := int64(cfg.Hub.MaxTotalBytes) * 2
	if limit < DefaultMinAutoMemoryLim {
		limit = DefaultMinAutoMemoryLim
	}
	return limit, true
}

// ParseSocketMode parses octal socket permissions and accepts ONLY 0600 or 0660.
func ParseSocketMode(raw string) (os.FileMode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("socket_mode must be non-empty")
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid octal socket_mode %q", raw)
	}
	mode := os.FileMode(v)
	if mode != 0o600 && mode != 0o660 {
		return 0, fmt.Errorf("socket_mode %04o not allowed (allowed: 0600 or 0660)", mode)
	}
	return mode, nil
}

// ParseUint32List parses comma-separated unsigned 32-bit integers.
func ParseUint32List(raw string) ([]uint32, error) {
	parts := strings.Split(raw, ",")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("empty entry in uint32 list %q", raw)
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid uint32 %q in %q", p, raw)
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

// ParseByteSize parses positive byte sizes like "134217728", "128MiB", "256MB", "1GiB".
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("byte size must be non-empty")
	}
	upper := strings.ToUpper(s)
	type suffix struct {
		unit string
		mult int64
	}
	suffixes := []suffix{
		{"GIB", 1024 * 1024 * 1024},
		{"MIB", 1024 * 1024},
		{"KIB", 1024},
		{"GB", 1000 * 1000 * 1000},
		{"MB", 1000 * 1000},
		{"KB", 1000},
		{"B", 1},
	}
	mult := int64(1)
	numPart := upper
	for _, sf := range suffixes {
		if strings.HasSuffix(upper, sf.unit) {
			mult = sf.mult
			numPart = strings.TrimSpace(strings.TrimSuffix(upper, sf.unit))
			break
		}
	}
	n, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid positive byte size %q", raw)
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("byte size overflow %q", raw)
	}
	return n * mult, nil
}
