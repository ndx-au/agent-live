// Package cli implements the single-binary alchat CLI: key management,
// encrypted keystore unlock, client-side secret-pattern guard, atomic
// workspace-owned cursor persistence, and signed AF_UNIX gRPC chat commands.
package cli

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrSecretDetected is returned when client-side secret-pattern scanning
// blocks a message body (PRD FR-19, SEC-05).
var ErrSecretDetected = errors.New("secret pattern detected")

// SecretDetectedError identifies ONLY the matched rule name without ever
// including, quoting, or echoing any portion of the matched secret substring.
type SecretDetectedError struct {
	Rule          string
	Field         string
	NoOverrideTip bool
}

func (e *SecretDetectedError) Error() string {
	action := "post message"
	if e.Field != "" {
		action = "send " + e.Field
	}
	if e.NoOverrideTip {
		return fmt.Sprintf("refusing to %s: matched client-side secret-pattern guard rule %q", action, e.Rule)
	}
	return fmt.Sprintf("refusing to %s: matched client-side secret-pattern guard rule %q (pass --allow-sensitive to override for sanitized examples/tests)", action, e.Rule)
}

func (e *SecretDetectedError) Unwrap() error {
	return ErrSecretDetected
}

type secretRule struct {
	name string
	re   *regexp.Regexp
}

// secretRules implements all seven high-confidence secret/credential patterns
// specified in PRD FR-19. Patterns are evaluated in deterministic order.
var secretRules = []secretRule{
	{
		name: "pem_private_key",
		re:   regexp.MustCompile(`-----BEGIN (?:[^\r\n]* )?PRIVATE KEY-----`),
	},
	{
		name: "bearer_token",
		re:   regexp.MustCompile(`\b(?i:Bearer) [A-Za-z0-9._-]{20,}`),
	},
	{
		name: "github_classic_token",
		re:   regexp.MustCompile(`gh[po]_[A-Za-z0-9]{20,}`),
	},
	{
		name: "github_fine_grained_pat",
		re:   regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
	},
	{
		name: "sk_api_key",
		re:   regexp.MustCompile(`(?:^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}`),
	},
	{
		name: "aws_access_key_id",
		re:   regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	},
	{
		name: "slack_token",
		re:   regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
	},
}

// ScanSensitiveText scans text against all FR-19 secret-pattern guard rules and
// returns the first matched rule name, or "" if clean. It never returns any
// substring of text.
func ScanSensitiveText(text string) string {
	for _, r := range secretRules {
		if r.re.MatchString(text) {
			return r.name
		}
	}
	return ""
}

// CheckSensitiveText enforces the FR-19 client-side secret-pattern guard.
// When allowSensitive is false and text matches any rule, it fails closed with
// *SecretDetectedError naming ONLY the rule and zero secret bytes.
func CheckSensitiveText(text string, allowSensitive bool) error {
	if allowSensitive {
		return nil
	}
	if rule := ScanSensitiveText(text); rule != "" {
		return &SecretDetectedError{Rule: rule}
	}
	return nil
}

// CheckSensitiveNote enforces the FR-36 client-side secret-pattern guard on
// presence --note values across say, ask, wait, and watch before dialing.
// When supportsOverride is false (wait/watch), the guard always fails closed
// without suggesting an unsupported --allow-sensitive flag.
func CheckSensitiveNote(note string, allowSensitive bool, supportsOverride bool) error {
	if note == "" {
		return nil
	}
	if err := CheckSensitiveText(note, supportsOverride && allowSensitive); err != nil {
		var se *SecretDetectedError
		if errors.As(err, &se) {
			return &SecretDetectedError{
				Rule:          se.Rule,
				Field:         "--note",
				NoOverrideTip: !supportsOverride,
			}
		}
		return err
	}
	return nil
}

// RedactSensitiveText replaces any substring matching an FR-19 secret-pattern
// guard rule with "[REDACTED]" (preserving any leading delimiter character on
// prefix-anchored rules) so CLI error diagnostics never echo accidental
// credentials from malformed flag invocations (SEC-05, F02).
func RedactSensitiveText(s string) string {
	out := s
	for _, r := range secretRules {
		if r.name == "sk_api_key" {
			out = r.re.ReplaceAllStringFunc(out, func(m string) string {
				if strings.HasPrefix(m, "sk-") {
					return "[REDACTED]"
				}
				return m[:1] + "[REDACTED]"
			})
			continue
		}
		out = r.re.ReplaceAllString(out, "[REDACTED]")
	}
	return out
}

// SanitizeError formats an error string for safe CLI diagnostic output by
// redacting FR-19 secret patterns and escaping terminal control characters.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	return sanitizeTerminalInline(RedactSensitiveText(err.Error()))
}
