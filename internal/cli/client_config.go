//go:build unix

package cli

import (
	"bytes"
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
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
)

type clientFlagValues struct {
	configPath     string
	configDir      string
	socket         string
	keyID          string
	insecureNoAuth bool
	peer           string
	jsonFlag       bool
	humanFlag      bool
}

func registerClientFlags(fs *flag.FlagSet, v *clientFlagValues, includePeer bool) {
	fs.StringVar(&v.configPath, "config", "", "Path to optional JSON config file")
	fs.StringVar(&v.configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.StringVar(&v.socket, "socket", "", "AF_UNIX socket path (default: platform alchat socket)")
	fs.StringVar(&v.keyID, "key", "", "Ed25519 harness key ID to sign requests (env: ALCHAT_KEY)")
	fs.BoolVar(&v.insecureNoAuth, "insecure-no-auth", false, "Connect without Ed25519 signing (for local --insecure-no-auth daemons only)")
	fs.BoolVar(&v.jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&v.humanFlag, "human", false, "Emit concise human-readable output")
	if includePeer {
		fs.StringVar(&v.peer, "peer", "", "Target remote ndx-ip peer alias or ndi:... (M3)")
	}
}

type resolvedClientConfig struct {
	configDir      string
	socketPath     string
	keyID          string
	insecureNoAuth bool
	peer           string
	format         OutputFormat
}

// jsonClientConfig reads only client-relevant fields from shared config.json,
// tolerating server-only knobs while still rejecting malformed JSON or conflicts.
type jsonClientConfig struct {
	ConfigDir      *string `json:"config_dir"`
	Socket         *string `json:"socket"`
	Auth           *string `json:"auth"`
	InsecureNoAuth *bool   `json:"insecure_no_auth"`
}

func resolveClientConfig(v clientFlagValues, setFlags map[string]bool, ioCfg IO) (resolvedClientConfig, error) {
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
		configDir:      cfgDir,
		socketPath:     sockPath,
		insecureNoAuth: false,
		peer:           strings.TrimSpace(v.peer),
		format:         format,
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
	}

	// Layer 2: ALCHAT_* environment variables.
	if envDir := strings.TrimSpace(ioCfg.getenv(auth.EnvConfigDir)); envDir != "" {
		res.configDir = filepath.Clean(envDir)
	}
	if envSock := strings.TrimSpace(ioCfg.getenv("ALCHAT_SOCKET")); envSock != "" {
		res.socketPath = envSock
	}
	envKey := strings.TrimSpace(ioCfg.getenv("ALCHAT_KEY"))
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
	if envKey != "" {
		res.keyID = envKey
		res.insecureNoAuth = false
	}
	if envAuth != "" {
		res.insecureNoAuth = false
	}
	if hasEnvInsec {
		res.insecureNoAuth = envInsecVal
	}

	// Layer 3: explicit CLI flags (highest precedence).
	if setFlags["config-dir"] {
		res.configDir = filepath.Clean(strings.TrimSpace(v.configDir))
	}
	if setFlags["socket"] {
		res.socketPath = strings.TrimSpace(v.socket)
	}
	if setFlags["key"] {
		res.keyID = strings.TrimSpace(v.keyID)
		res.insecureNoAuth = false
	}
	if setFlags["insecure-no-auth"] {
		res.insecureNoAuth = v.insecureNoAuth
	}

	cleanSock, err := uds.ValidateSocketPath(res.socketPath, ioCfg.IsWSL2)
	if err != nil {
		return resolvedClientConfig{}, err
	}
	res.socketPath = cleanSock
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
	return &jc, nil
}

func resolveFromHandle(flagSet bool, flagVal string, ioCfg IO) (string, error) {
	if flagSet {
		trimmed := strings.TrimSpace(flagVal)
		if trimmed == "" {
			return "", errors.New("--from must be non-empty")
		}
		return trimmed, nil
	}
	if envFrom := strings.TrimSpace(ioCfg.getenv("ALCHAT_FROM")); envFrom != "" {
		return envFrom, nil
	}
	return "", errors.New("--from (or ALCHAT_FROM) is required")
}

func rejectRemotePeerM1(peer string) error {
	if strings.TrimSpace(peer) != "" {
		return errors.New("unimplemented: remote --peer federation is planned for M3 and is not enabled in M1")
	}
	return nil
}

type chatConn struct {
	cc     *grpc.ClientConn
	client agentlivev1.ChatServiceClient
	kp     *auth.KeyPair
}

func (c *chatConn) Close() {
	if c == nil {
		return
	}
	if c.cc != nil {
		_ = c.cc.Close()
	}
	if c.kp != nil {
		ZeroBytes(c.kp.PrivateKey)
	}
}

func dialChat(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
	var kp *auth.KeyPair
	if !cfg.insecureNoAuth {
		if cfg.keyID == "" {
			return nil, errors.New("authentication required: specify --key <key_id> or ALCHAT_KEY (or pass --insecure-no-auth for an unauthenticated local daemon)")
		}
		unlocked, err := UnlockKey(cfg.configDir, cfg.keyID, ioCfg)
		if err != nil {
			return nil, fmt.Errorf("unlock key %q: %w", cfg.keyID, err)
		}
		kp = unlocked
	}

	cc, err := grpcserver.DialUnix(cfg.socketPath, kp)
	if err != nil {
		if kp != nil {
			ZeroBytes(kp.PrivateKey)
		}
		return nil, fmt.Errorf("dial %q: %w", cfg.socketPath, err)
	}
	return &chatConn{
		cc:     cc,
		client: agentlivev1.NewChatServiceClient(cc),
		kp:     kp,
	}, nil
}
