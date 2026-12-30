//go:build openbsd

package platform

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// ApplyPostBindSandbox restricts the running OpenBSD alchat serve process using
// unveil(2), unveil(NULL, NULL) lock (UnveilBlock), and pledge(2) immediately
// after the AF_UNIX listener has been bound and configured (PRD Section 7).
func ApplyPostBindSandbox(cfg SandboxConfig) (SandboxResult, error) {
	// Only unveil DenyKeysDir ("") when the directory actually exists on disk;
	// system installs running as _alchat keep only authorized_keys.json under
	// /etc/alchat with no keys/ subdirectory, where unveiling a missing path
	// would return ENOENT.
	effective := cfg
	if strings.TrimSpace(effective.DenyKeysDir) != "" {
		if _, err := os.Lstat(effective.DenyKeysDir); errors.Is(err, os.ErrNotExist) {
			effective.DenyKeysDir = ""
		}
	}
	if ns := strings.TrimSpace(effective.NotifySocket); ns != "" {
		if _, err := os.Lstat(ns); errors.Is(err, os.ErrNotExist) {
			effective.NotifySocket = ""
		}
	}

	plan := BuildOpenBSDSandboxPlan(effective)

	for _, rule := range plan.Unveils {
		if err := unix.Unveil(rule.Path, rule.Perms); err != nil {
			return SandboxResult{Applied: false, Plan: plan}, fmt.Errorf("openbsd unveil(%q, %q): %w", rule.Path, rule.Perms, err)
		}
	}
	if err := unix.UnveilBlock(); err != nil {
		return SandboxResult{Applied: false, Plan: plan}, fmt.Errorf("openbsd unveil lock: %w", err)
	}
	if err := unix.PledgePromises(plan.Promises); err != nil {
		return SandboxResult{Applied: false, Plan: plan}, fmt.Errorf("openbsd pledge(%q): %w", plan.Promises, err)
	}

	return SandboxResult{Applied: true, Plan: plan}, nil
}
