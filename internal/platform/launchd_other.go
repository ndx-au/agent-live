//go:build !darwin

package platform

import (
	"fmt"
	"strings"
)

func activateLaunchdSocket(opts ActivateOptions) (*ActivatedListener, error) {
	lookup := opts.lookupEnv()
	if v, ok := lookup(EnvLaunchdSocketName); ok && strings.TrimSpace(v) != "" {
		return nil, fmt.Errorf("%w: %s is only supported on macOS (darwin)", ErrUnsupportedActivation, EnvLaunchdSocketName)
	}
	if v, ok := lookup(EnvLaunchdFD); ok && strings.TrimSpace(v) != "" {
		return nil, fmt.Errorf("%w: %s is only supported on macOS (darwin)", ErrUnsupportedActivation, EnvLaunchdFD)
	}
	return nil, nil
}
