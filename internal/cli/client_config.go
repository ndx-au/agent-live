//go:build unix

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type trackedSingleFlag struct {
	values []string
}

func (f *trackedSingleFlag) String() string {
	if f == nil || len(f.values) == 0 {
		return ""
	}
	return f.values[len(f.values)-1]
}

func (f *trackedSingleFlag) Set(raw string) error {
	f.values = append(f.values, raw)
	return nil
}

type clientFlagValues struct {
	configPath     string
	configDir      string
	socket         string
	keyID          string
	insecureNoAuth bool
	peer           trackedSingleFlag
	directBroker   trackedSingleFlag
	jsonFlag       bool
	humanFlag      bool
}

func registerClientFlags(fs *flag.FlagSet, v *clientFlagValues, includePeer bool) {
	fs.StringVar(&v.configPath, "config", "", "Path to optional JSON config file")
	fs.StringVar(&v.configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.StringVar(&v.socket, "socket", "", "AF_UNIX socket path (default: platform alchat socket)")
	fs.StringVar(&v.keyID, "key", "", "Ed25519 harness key ID to sign requests (env: ALCHAT_KEY; default: qualified runtime harness)")
	fs.BoolVar(&v.insecureNoAuth, "insecure-no-auth", false, "Connect without Ed25519 signing (for local --insecure-no-auth daemons only)")
	fs.BoolVar(&v.jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&v.humanFlag, "human", false, "Emit concise human-readable output")
	if includePeer {
		fs.Var(&v.peer, "peer", "Target remote ndx-ip `peer` alias or ndi:... (M3)")
		fs.Var(&v.directBroker, "direct-broker", "Secondary daemonless ndx-netd /broker/v1/* `socket` path (requires --peer, env: ALCHAT_DIRECT_BROKER)")
	}
}

type resolvedClientConfig struct {
	configDir       string
	unlockConfigDir string // managed <config-dir> ONLY (--config-dir > ALCHAT_CONFIG_DIR > XDG > ~/.config/alchat); never overridden by --config/ALCHAT_CONFIG (FR-44, OPS-02)
	socketPath      string
	keyID           string
	keySource       KeySource
	keyResolveErr   error
	insecureNoAuth  bool
	peer            string
	directBroker    string
	ndxReadService  string
	ndxWriteService string
	peers           map[string]string
	format          OutputFormat
}

func (c resolvedClientConfig) requiresLocalAuthKey() bool {
	return !c.insecureNoAuth && c.directBroker == ""
}

func (c resolvedClientConfig) hasAuthenticatedLocalKey() bool {
	return c.requiresLocalAuthKey() && c.keyID != ""
}

func missingAuthKeyError(supplyDefaultFrom bool) error {
	if supplyDefaultFrom {
		return fmt.Errorf("%w; specify --key <harness> or set ALCHAT_KEY=<harness> (the resolved key_id also supplies the default --from handle, or pass --insecure-no-auth with --from <handle> for an unauthenticated local daemon)", ErrMissingAuthKey)
	}
	return fmt.Errorf("%w; specify --key <harness> or set ALCHAT_KEY=<harness> (or pass --insecure-no-auth for an unauthenticated local daemon)", ErrMissingAuthKey)
}

// jsonClientConfig reads only client-relevant fields from shared config.json,
// tolerating server-only knobs while rejecting malformed JSON, conflicts, and
// forbidden workstation_unlock_file fields (FR-44, OPS-02).
type jsonClientConfig struct {
	ConfigDir             *string           `json:"config_dir"`
	Socket                *string           `json:"socket"`
	Auth                  *string           `json:"auth"`
	InsecureNoAuth        *bool             `json:"insecure_no_auth"`
	NDXBrokerSocket       *string           `json:"ndx_broker_socket"`
	NDXReadService        *string           `json:"ndx_read_service"`
	NDXC1Service          *string           `json:"ndx_c1_service"`
	NDXWriteService       *string           `json:"ndx_write_service"`
	NDXC2Service          *string           `json:"ndx_c2_service"`
	Peers                 map[string]string `json:"peers"`
	WorkstationUnlockFile *json.RawMessage  `json:"workstation_unlock_file"`
}

func resolveClientConfig(v clientFlagValues, setFlags map[string]bool, ioCfg IO) (resolvedClientConfig, error) {
	ioCfg = ioCfg.normalize()
	format, err := resolveOutputFormat(v.jsonFlag, v.humanFlag, ioCfg.stdoutIsTTY())
	if err != nil {
		return resolvedClientConfig{}, err
	}

	// Reject directly conflicting explicit CLI flags.
	if setFlags["key"] && setFlags["insecure-no-auth"] && v.insecureNoAuth && strings.TrimSpace(v.keyID) != "" {
		return resolvedClientConfig{}, errors.New("conflicting flags: --key cannot be combined with --insecure-no-auth")
	}

	// Validate explicit CLI empty values before default config.json lookup.
	var cliConfigDirOverride string
	if setFlags["config-dir"] {
		trimmed := strings.TrimSpace(v.configDir)
		if trimmed == "" {
			return resolvedClientConfig{}, errors.New("--config-dir must be non-empty")
		}
		cliConfigDirOverride = trimmed
	}
	if setFlags["socket"] && strings.TrimSpace(v.socket) == "" {
		return resolvedClientConfig{}, errors.New("--socket must be non-empty")
	}
	if setFlags["key"] && strings.TrimSpace(v.keyID) == "" {
		return resolvedClientConfig{}, errors.New("--key must be non-empty")
	}

	// FR-35 (F01): Validate EVERY explicit --peer assignment (and reject repeated
	// --peer flags unambiguously) so empty/whitespace assignments can never be
	// masked by a subsequent valid --peer flag.
	var resolvedPeer string
	if setFlags["peer"] || len(v.peer.values) > 0 {
		if len(v.peer.values) == 0 {
			return resolvedClientConfig{}, errors.New("--peer must be non-empty")
		}
		for _, raw := range v.peer.values {
			if strings.TrimSpace(raw) == "" {
				return resolvedClientConfig{}, errors.New("--peer must be non-empty")
			}
		}
		if len(v.peer.values) > 1 {
			return resolvedClientConfig{}, errors.New("--peer may only be specified once")
		}
		resolvedPeer = strings.TrimSpace(v.peer.values[0])
	}

	var cliDirectBroker string
	if setFlags["direct-broker"] || len(v.directBroker.values) > 0 {
		if len(v.directBroker.values) == 0 {
			return resolvedClientConfig{}, errors.New("--direct-broker must be non-empty")
		}
		for _, raw := range v.directBroker.values {
			if strings.TrimSpace(raw) == "" {
				return resolvedClientConfig{}, errors.New("--direct-broker must be non-empty")
			}
		}
		if len(v.directBroker.values) > 1 {
			return resolvedClientConfig{}, errors.New("--direct-broker may only be specified once")
		}
		cliDirectBroker = strings.TrimSpace(v.directBroker.values[0])
	}

	// Layer 0: built-in safe defaults.
	cfgDir, err := auth.ResolveConfigDir(cliConfigDirOverride, ioCfg.getenv, ioCfg.HomeDir)
	if err != nil {
		return resolvedClientConfig{}, err
	}
	sockPath, err := uds.DefaultSocketPath(uds.DefaultPathOptions{
		Getenv:  ioCfg.getenv,
		Geteuid: ioCfg.Geteuid,
		IsWSL2:  ioCfg.IsWSL2,
	})
	if err != nil {
		return resolvedClientConfig{}, err
	}
	res := resolvedClientConfig{
		configDir:       cfgDir,
		unlockConfigDir: cfgDir,
		socketPath:      sockPath,
		keySource:       KeySourceNone,
		insecureNoAuth:  false,
		peer:            resolvedPeer,
		ndxReadService:  config.DefaultNDXReadService,
		ndxWriteService: config.DefaultNDXWriteService,
		format:          format,
	}

	// Locate optional JSON config file (--config > ALCHAT_CONFIG > <configDir>/config.json).
	explicitCfgPath := ""
	if setFlags["config"] {
		explicitCfgPath = strings.TrimSpace(v.configPath)
		if explicitCfgPath == "" {
			return resolvedClientConfig{}, errors.New("--config must be non-empty")
		}
	} else if envCfg := strings.TrimSpace(ioCfg.getenv("ALCHAT_CONFIG")); envCfg != "" {
		explicitCfgPath = envCfg
	}

	var configFileToLoad string
	if explicitCfgPath != "" {
		configFileToLoad = filepath.Clean(explicitCfgPath)
		if _, err := os.Stat(configFileToLoad); err != nil {
			return resolvedClientConfig{}, fmt.Errorf("explicit config file %q: %w", configFileToLoad, err)
		}
	} else {
		candidate := filepath.Join(res.configDir, config.DefaultConfigFileName)
		if _, err := os.Stat(candidate); err == nil {
			configFileToLoad = candidate
		} else if !errors.Is(err, os.ErrNotExist) {
			return resolvedClientConfig{}, fmt.Errorf("stat default config file %q: %w", candidate, err)
		}
	}

	// Layer 1: optional JSON config file.
	if configFileToLoad != "" {
		jc, err := loadClientJSONConfig(configFileToLoad)
		if err != nil {
			return resolvedClientConfig{}, err
		}
		if jc.ConfigDir != nil {
			trimmed := strings.TrimSpace(*jc.ConfigDir)
			if trimmed == "" {
				return resolvedClientConfig{}, fmt.Errorf("config file %q: config_dir must be non-empty", configFileToLoad)
			}
			res.configDir = filepath.Clean(trimmed)
		}
		if jc.Socket != nil {
			trimmed := strings.TrimSpace(*jc.Socket)
			if trimmed == "" {
				return resolvedClientConfig{}, fmt.Errorf("config file %q: socket must be non-empty", configFileToLoad)
			}
			res.socketPath = trimmed
		}
		if jc.Auth != nil && jc.InsecureNoAuth != nil && *jc.InsecureNoAuth && strings.EqualFold(strings.TrimSpace(*jc.Auth), config.DefaultAuthModeRequired) {
			return resolvedClientConfig{}, fmt.Errorf("config file %q: auth=required cannot be combined with insecure_no_auth=true", configFileToLoad)
		}
		if jc.Auth != nil {
			if !strings.EqualFold(strings.TrimSpace(*jc.Auth), config.DefaultAuthModeRequired) {
				return resolvedClientConfig{}, fmt.Errorf("config file %q: unsupported auth mode %q", configFileToLoad, *jc.Auth)
			}
			res.insecureNoAuth = false
		}
		if jc.InsecureNoAuth != nil {
			res.insecureNoAuth = *jc.InsecureNoAuth
		}
		if jc.NDXReadService != nil && strings.TrimSpace(*jc.NDXReadService) != "" {
			res.ndxReadService = strings.TrimSpace(*jc.NDXReadService)
		} else if jc.NDXC1Service != nil && strings.TrimSpace(*jc.NDXC1Service) != "" {
			res.ndxReadService = strings.TrimSpace(*jc.NDXC1Service)
		}
		if jc.NDXWriteService != nil && strings.TrimSpace(*jc.NDXWriteService) != "" {
			res.ndxWriteService = strings.TrimSpace(*jc.NDXWriteService)
		} else if jc.NDXC2Service != nil && strings.TrimSpace(*jc.NDXC2Service) != "" {
			res.ndxWriteService = strings.TrimSpace(*jc.NDXC2Service)
		}
		if jc.Peers != nil {
			peers := make(map[string]string, len(jc.Peers))
			for alias, target := range jc.Peers {
				if err := config.ValidatePeerAlias(alias); err != nil {
					return resolvedClientConfig{}, fmt.Errorf("config file %q: %w", configFileToLoad, err)
				}
				cleanTarget, err := config.ValidatePeerTarget(target)
				if err != nil {
					return resolvedClientConfig{}, fmt.Errorf("config file %q: peers[%q]: %w", configFileToLoad, alias, err)
				}
				peers[alias] = cleanTarget
			}
			res.peers = peers
		}
	}

	// Layer 2: ALCHAT_* environment variables.
	if envDir := strings.TrimSpace(ioCfg.getenv(auth.EnvConfigDir)); envDir != "" {
		res.configDir = filepath.Clean(envDir)
	}
	if envSock := strings.TrimSpace(ioCfg.getenv("ALCHAT_SOCKET")); envSock != "" {
		res.socketPath = envSock
	}
	rawEnvKey, envKeyPresent := ioCfg.LookupEnv("ALCHAT_KEY")
	envKey := strings.TrimSpace(rawEnvKey)
	envAuth := strings.TrimSpace(ioCfg.getenv("ALCHAT_AUTH"))
	envInsec := strings.TrimSpace(ioCfg.getenv("ALCHAT_INSECURE_NO_AUTH"))

	var (
		hasEnvInsec bool
		envInsecVal bool
	)
	if envInsec != "" {
		b, err := strconv.ParseBool(envInsec)
		if err != nil {
			return resolvedClientConfig{}, fmt.Errorf("ALCHAT_INSECURE_NO_AUTH: invalid boolean %q", envInsec)
		}
		hasEnvInsec = true
		envInsecVal = b
	}
	if envAuth != "" && !strings.EqualFold(envAuth, config.DefaultAuthModeRequired) {
		return resolvedClientConfig{}, fmt.Errorf("ALCHAT_AUTH: unsupported auth mode %q", envAuth)
	}
	if envAuth != "" && hasEnvInsec && envInsecVal {
		return resolvedClientConfig{}, errors.New("conflicting env: ALCHAT_AUTH=required cannot be combined with ALCHAT_INSECURE_NO_AUTH=true")
	}
	if envKey != "" && hasEnvInsec && envInsecVal {
		return resolvedClientConfig{}, errors.New("conflicting env: ALCHAT_KEY cannot be combined with ALCHAT_INSECURE_NO_AUTH=true")
	}
	cliOverridesEnvKey := setFlags["key"] || (setFlags["insecure-no-auth"] && v.insecureNoAuth)
	if envKeyPresent && !cliOverridesEnvKey {
		if envKey == "" {
			return resolvedClientConfig{}, errors.New("ALCHAT_KEY must be non-empty (unset ALCHAT_KEY or provide a valid key ID)")
		}
		if err := auth.ValidateKeyID(envKey); err != nil {
			return resolvedClientConfig{}, fmt.Errorf("ALCHAT_KEY: %w", err)
		}
		res.keyID = envKey
		res.keySource = KeySourceEnv
		res.insecureNoAuth = false
	} else if envKey != "" {
		res.keyID = envKey
		res.keySource = KeySourceEnv
		res.insecureNoAuth = false
	}
	if envAuth != "" {
		res.insecureNoAuth = false
	}
	if hasEnvInsec {
		res.insecureNoAuth = envInsecVal
	}
	if envReadSvc := strings.TrimSpace(ioCfg.getenv("ALCHAT_NDX_READ_SERVICE")); envReadSvc != "" {
		res.ndxReadService = envReadSvc
	} else if envC1Svc := strings.TrimSpace(ioCfg.getenv("ALCHAT_NDX_C1_SERVICE")); envC1Svc != "" {
		res.ndxReadService = envC1Svc
	}
	if envWriteSvc := strings.TrimSpace(ioCfg.getenv("ALCHAT_NDX_WRITE_SERVICE")); envWriteSvc != "" {
		res.ndxWriteService = envWriteSvc
	} else if envC2Svc := strings.TrimSpace(ioCfg.getenv("ALCHAT_NDX_C2_SERVICE")); envC2Svc != "" {
		res.ndxWriteService = envC2Svc
	}
	if envPeers := strings.TrimSpace(ioCfg.getenv("ALCHAT_PEERS")); envPeers != "" {
		parsed, err := config.ParsePeerAliasPairs([]string{envPeers})
		if err != nil {
			return resolvedClientConfig{}, fmt.Errorf("ALCHAT_PEERS: %w", err)
		}
		if res.peers == nil {
			res.peers = make(map[string]string, len(parsed))
		}
		for k, val := range parsed {
			res.peers[k] = val
		}
	}
	if envDirectBroker := strings.TrimSpace(ioCfg.getenv("ALCHAT_DIRECT_BROKER")); envDirectBroker != "" {
		res.directBroker = envDirectBroker
	}

	// Layer 3: explicit CLI flags (highest precedence).
	if setFlags["config-dir"] {
		res.configDir = filepath.Clean(strings.TrimSpace(v.configDir))
	}
	if setFlags["socket"] {
		res.socketPath = strings.TrimSpace(v.socket)
	}
	if setFlags["key"] {
		trimmedKey := strings.TrimSpace(v.keyID)
		if err := auth.ValidateKeyID(trimmedKey); err != nil {
			return resolvedClientConfig{}, fmt.Errorf("--key: %w", err)
		}
		res.keyID = trimmedKey
		res.keySource = KeySourceFlag
		res.insecureNoAuth = false
	}
	if setFlags["insecure-no-auth"] {
		res.insecureNoAuth = v.insecureNoAuth
	}
	if res.insecureNoAuth {
		res.keyID = ""
		res.keySource = KeySourceNone
		res.keyResolveErr = nil
	}
	if setFlags["direct-broker"] || cliDirectBroker != "" {
		res.directBroker = cliDirectBroker
	}

	cleanSock, err := uds.ValidateSocketPath(res.socketPath, ioCfg.IsWSL2)
	if err != nil {
		return resolvedClientConfig{}, err
	}
	res.socketPath = cleanSock
	if res.directBroker != "" {
		if res.peer == "" {
			return resolvedClientConfig{}, errors.New("--direct-broker / ALCHAT_DIRECT_BROKER requires --peer")
		}
		cleanBroker, err := uds.ValidateSocketPath(res.directBroker, ioCfg.IsWSL2)
		if err != nil {
			return resolvedClientConfig{}, fmt.Errorf("invalid --direct-broker: %w", err)
		}
		res.directBroker = cleanBroker
	}
	if err := config.ValidateServiceName(res.ndxReadService); err != nil {
		return resolvedClientConfig{}, err
	}
	if err := config.ValidateServiceName(res.ndxWriteService); err != nil {
		return resolvedClientConfig{}, err
	}

	// FR-42: Resolve local key identity from empirically qualified standalone
	// harness runtime markers ONLY when authenticated local mode is active
	// (never under --insecure-no-auth or independent --direct-broker) and no
	// explicit --key or ALCHAT_KEY was provided.
	if !res.insecureNoAuth && res.directBroker == "" && res.keyID == "" {
		rtKeyID, rtErr := ResolveRuntimeHarnessKey(res.configDir, ioCfg.LookupEnv)
		if rtErr != nil {
			res.keyResolveErr = rtErr
		} else if rtKeyID != "" {
			res.keyID = rtKeyID
			res.keySource = KeySourceRuntime
		}
	}
	return res, nil
}

func loadClientJSONConfig(path string) (*jsonClientConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	var jc jsonClientConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&jc); err != nil {
		return nil, fmt.Errorf("parse config file %q: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config file %q: unexpected trailing content", path)
	}
	if jc.WorkstationUnlockFile != nil {
		return nil, fmt.Errorf("config file %q: workstation_unlock_file is not permitted in config.json (workstation unlock enrollment is isolated to managed %s)", path, auth.ClientConfigFile)
	}
	return &jc, nil
}

func resolveFromHandle(flagSet bool, flagVal string, cfg resolvedClientConfig, ioCfg IO) (string, FromSource, error) {
	ioCfg = ioCfg.normalize()
	if flagSet {
		trimmed := strings.TrimSpace(flagVal)
		if trimmed == "" {
			return "", FromSourceNone, errors.New("--from must be non-empty")
		}
		if err := hub.ValidateHandle("from", trimmed); err != nil {
			return "", FromSourceNone, fmt.Errorf("--from: %w", err)
		}
		return trimmed, FromSourceFlag, nil
	}
	if rawEnv, ok := ioCfg.LookupEnv("ALCHAT_FROM"); ok {
		trimmed := strings.TrimSpace(rawEnv)
		if trimmed == "" {
			return "", FromSourceNone, errors.New("ALCHAT_FROM must be non-empty (unset ALCHAT_FROM or provide a valid handle)")
		}
		if err := hub.ValidateHandle("from", trimmed); err != nil {
			return "", FromSourceNone, fmt.Errorf("ALCHAT_FROM: %w", err)
		}
		return trimmed, FromSourceEnv, nil
	}
	if cfg.hasAuthenticatedLocalKey() {
		if err := hub.ValidateHandle("from", cfg.keyID); err != nil {
			return "", FromSourceNone, fmt.Errorf("default --from from key_id %q: %w", cfg.keyID, err)
		}
		return cfg.keyID, FromSourceKeyID, nil
	}
	if cfg.requiresLocalAuthKey() {
		if cfg.keyResolveErr != nil {
			return "", FromSourceNone, cfg.keyResolveErr
		}
		return "", FromSourceNone, missingAuthKeyError(true)
	}
	return "", FromSourceNone, errors.New("--from (or ALCHAT_FROM) is required")
}

// resolveStatusFromPreview reports how a client sender/presence handle would
// resolve for the current environment in `alchat status` without mutating
// behavior or disclosing invalid/raw environment strings (FR-42, SEC-05).
func resolveStatusFromPreview(cfg resolvedClientConfig, ioCfg IO) (string, FromSource) {
	ioCfg = ioCfg.normalize()
	if rawEnv, ok := ioCfg.LookupEnv("ALCHAT_FROM"); ok {
		trimmed := strings.TrimSpace(rawEnv)
		if trimmed != "" && hub.ValidateHandle("from", trimmed) == nil {
			return trimmed, FromSourceEnv
		}
		// Explicitly empty or invalid ALCHAT_FROM would fail closed on chat commands.
		return "", FromSourceNone
	}
	if cfg.hasAuthenticatedLocalKey() && hub.ValidateHandle("from", cfg.keyID) == nil {
		return cfg.keyID, FromSourceKeyID
	}
	return "", FromSourceNone
}

func buildStatusClientDiagnostics(cfg resolvedClientConfig, conn *chatConn, ioCfg IO) *ClientStatusJSON {
	keySource := cfg.keySource
	if keySource == "" {
		keySource = KeySourceNone
	}
	keyID := ""
	if cfg.hasAuthenticatedLocalKey() {
		keyID = cfg.keyID
	} else {
		keySource = KeySourceNone
	}

	from, fromSource := resolveStatusFromPreview(cfg, ioCfg)

	unlockSource := UnlockSourceNone
	if conn != nil && conn.unlockSource != "" {
		unlockSource = conn.unlockSource
	} else if !cfg.insecureNoAuth && cfg.directBroker == "" {
		unlockDir := cfg.unlockConfigDir
		if unlockDir == "" {
			unlockDir = cfg.configDir
		}
		unlockSource = ClassifyUnlockSource(unlockDir, false, ioCfg)
	}

	return &ClientStatusJSON{
		KeyID:        keyID,
		KeySource:    keySource,
		From:         from,
		FromSource:   fromSource,
		UnlockSource: unlockSource,
	}
}

func rejectRemotePeerStatus(peer, directBroker string) error {
	if strings.TrimSpace(peer) != "" || strings.TrimSpace(directBroker) != "" {
		return errors.New("status is strictly local-only (--peer and --direct-broker are not permitted)")
	}
	return nil
}

type chatConn struct {
	cc           *grpc.ClientConn
	client       agentlivev1.ChatServiceClient
	kp           *auth.KeyPair
	unlockSource UnlockSource
	brokerClient *brokerclient.Client
	directProxy  *grpcserver.BrokerProxy
}

func (c *chatConn) Close() {
	if c == nil {
		return
	}
	if c.cc != nil {
		_ = c.cc.Close()
	}
	if c.brokerClient != nil {
		_ = c.brokerClient.Close()
	}
	if c.kp != nil {
		ZeroBytes(c.kp.PrivateKey)
	}
}

func dialChat(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
	if cfg.directBroker != "" {
		bc, err := brokerclient.New(cfg.directBroker)
		if err != nil {
			return nil, fmt.Errorf("direct-broker %q: %w", cfg.directBroker, err)
		}
		proxy, err := grpcserver.NewBrokerProxy(grpcserver.BrokerProxyConfig{
			Client:       bc,
			ReadService:  cfg.ndxReadService,
			WriteService: cfg.ndxWriteService,
			Peers:        cfg.peers,
		})
		if err != nil {
			_ = bc.Close()
			return nil, fmt.Errorf("direct-broker proxy: %w", err)
		}
		return &chatConn{
			client:       &directBrokerChatClient{proxy: proxy},
			unlockSource: UnlockSourceNone,
			brokerClient: bc,
			directProxy:  proxy,
		}, nil
	}

	var (
		kp           *auth.KeyPair
		unlockSource = UnlockSourceNone
	)
	if !cfg.insecureNoAuth {
		if cfg.keyResolveErr != nil {
			return nil, cfg.keyResolveErr
		}
		if cfg.keyID == "" {
			return nil, missingAuthKeyError(false)
		}
		unlockDir := cfg.unlockConfigDir
		if unlockDir == "" {
			unlockDir = cfg.configDir
		}
		unlocked, resolvedSrc, err := UnlockKeyWithConfigDirs(cfg.configDir, unlockDir, cfg.keyID, ioCfg)
		if err != nil {
			return nil, fmt.Errorf("unlock key %q: %w", cfg.keyID, err)
		}
		kp = unlocked
		unlockSource = resolvedSrc
	}

	cc, err := grpcserver.DialUnix(cfg.socketPath, kp)
	if err != nil {
		if kp != nil {
			ZeroBytes(kp.PrivateKey)
		}
		return nil, fmt.Errorf("dial %q: %w", cfg.socketPath, err)
	}
	return &chatConn{
		cc:           cc,
		client:       agentlivev1.NewChatServiceClient(cc),
		kp:           kp,
		unlockSource: unlockSource,
	}, nil
}

type directBrokerChatClient struct {
	proxy *grpcserver.BrokerProxy
}

func (d *directBrokerChatClient) Post(ctx context.Context, in *agentlivev1.PostRequest, _ ...grpc.CallOption) (*agentlivev1.PostResponse, error) {
	return d.proxy.Post(ctx, in)
}

func (d *directBrokerChatClient) Read(ctx context.Context, in *agentlivev1.ReadRequest, _ ...grpc.CallOption) (*agentlivev1.ReadResponse, error) {
	return d.proxy.Read(ctx, in)
}

func (d *directBrokerChatClient) Tail(ctx context.Context, in *agentlivev1.TailRequest, _ ...grpc.CallOption) (*agentlivev1.TailResponse, error) {
	return d.proxy.Tail(ctx, in)
}

func (d *directBrokerChatClient) Wait(ctx context.Context, in *agentlivev1.WaitRequest, _ ...grpc.CallOption) (*agentlivev1.WaitResponse, error) {
	return d.proxy.Wait(ctx, in)
}

func (d *directBrokerChatClient) Watch(_ context.Context, _ *agentlivev1.WatchRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentlivev1.WatchEvent], error) {
	return nil, status.Error(codes.Unimplemented, "direct-broker watch must use BrokerProxy.Watch")
}

func (d *directBrokerChatClient) ListRooms(ctx context.Context, in *agentlivev1.ListRoomsRequest, _ ...grpc.CallOption) (*agentlivev1.ListRoomsResponse, error) {
	return d.proxy.ListRooms(ctx, in)
}

func (d *directBrokerChatClient) Who(ctx context.Context, in *agentlivev1.WhoRequest, _ ...grpc.CallOption) (*agentlivev1.WhoResponse, error) {
	return d.proxy.Who(ctx, in)
}

func (d *directBrokerChatClient) Leave(_ context.Context, _ *agentlivev1.LeaveRequest, _ ...grpc.CallOption) (*agentlivev1.LeaveResponse, error) {
	return nil, status.Error(codes.Unimplemented, "leave is strictly local-only")
}

func (d *directBrokerChatClient) Clear(_ context.Context, _ *agentlivev1.ClearRequest, _ ...grpc.CallOption) (*agentlivev1.ClearResponse, error) {
	return nil, status.Error(codes.Unimplemented, "clear is strictly local-only")
}

func (d *directBrokerChatClient) Status(_ context.Context, _ *agentlivev1.StatusRequest, _ ...grpc.CallOption) (*agentlivev1.StatusResponse, error) {
	return nil, status.Error(codes.Unimplemented, "status is strictly local-only")
}
