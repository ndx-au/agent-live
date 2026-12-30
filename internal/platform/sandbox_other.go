//go:build !openbsd

package platform

// ApplyPostBindSandbox is a clean no-op on non-OpenBSD platforms. Linux
// confinement is enforced by the hardened systemd unit directives
// (deploy/systemd/*.service).
func ApplyPostBindSandbox(cfg SandboxConfig) (SandboxResult, error) {
	return SandboxResult{
		Applied: false,
		Plan:    BuildOpenBSDSandboxPlan(cfg),
	}, nil
}
