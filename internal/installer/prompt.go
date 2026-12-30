package installer

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
)

const (
	maxPromptLineBytes = 8192
	maxTTYAttempts     = 3
)

// SelectionTarget identifies one harness key_id selected for provisioning.
type SelectionTarget struct {
	KeyID   string
	Harness string
}

// ParseDetectedSelection parses a user selection line against detected harnesses.
// Accepted inputs:
//   - "" or "none" -> zero harnesses
//   - "all" -> all detected harnesses in canonical order
//   - comma-separated 1-based indices (e.g. "1,3"), canonical key_ids
//     (e.g. "claude-code,pi"), or detected standard binary names (e.g. "agy").
func ParseDetectedSelection(input string, detected []DetectedHarness) ([]SelectionTarget, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return []SelectionTarget{}, nil
	}
	if strings.EqualFold(trimmed, "all") {
		out := make([]SelectionTarget, 0, len(detected))
		for _, d := range detected {
			out = append(out, SelectionTarget{
				KeyID:   d.KeyID,
				Harness: d.KeyID,
			})
		}
		return out, nil
	}

	// Build lookup map of detected canonical key_ids and their standard binary aliases.
	byAlias := make(map[string]DetectedHarness, len(detected)*2)
	for _, d := range detected {
		byAlias[strings.ToLower(d.KeyID)] = d
		if probe, ok := StandardHarnessByID(d.KeyID); ok {
			for _, bin := range probe.Binaries {
				lowerBin := strings.ToLower(bin)
				if _, exists := byAlias[lowerBin]; !exists {
					byAlias[lowerBin] = d
				}
			}
		}
	}

	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]SelectionTarget, 0, len(parts))

	for _, rawPart := range parts {
		tok := strings.TrimSpace(rawPart)
		if tok == "" {
			return nil, fmt.Errorf("%w: empty item in harness selection %q", ErrInvalidOption, input)
		}
		if strings.EqualFold(tok, "all") || strings.EqualFold(tok, "none") {
			return nil, fmt.Errorf("%w: %q cannot be combined with other selections", ErrInvalidOption, tok)
		}

		var chosen DetectedHarness
		if idx, err := strconv.Atoi(tok); err == nil {
			if idx < 1 || idx > len(detected) {
				return nil, fmt.Errorf("%w: selection index %d out of range (1..%d)", ErrInvalidOption, idx, len(detected))
			}
			chosen = detected[idx-1]
		} else {
			match, ok := byAlias[strings.ToLower(tok)]
			if !ok {
				return nil, fmt.Errorf("%w: %q is not a detected harness (enter detected numbers/names here, or add custom IDs at the next prompt)", ErrInvalidOption, tok)
			}
			chosen = match
		}

		if _, dup := seen[chosen.KeyID]; dup {
			continue
		}
		seen[chosen.KeyID] = struct{}{}
		out = append(out, SelectionTarget{
			KeyID:   chosen.KeyID,
			Harness: chosen.KeyID,
		})
	}
	return out, nil
}

// ParseCustomHarnesses parses a comma-separated list of custom harness key_ids.
// Blank input or "none" returns an empty slice. Every non-empty token is
// strictly validated via auth.ValidateKeyID.
func ParseCustomHarnesses(input string) ([]SelectionTarget, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return []SelectionTarget{}, nil
	}

	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]SelectionTarget, 0, len(parts))

	for _, rawPart := range parts {
		tok := strings.TrimSpace(rawPart)
		if tok == "" {
			return nil, fmt.Errorf("%w: empty entry in custom harness list %q", ErrInvalidOption, input)
		}
		if strings.EqualFold(tok, "none") {
			return nil, fmt.Errorf("%w: %q cannot be combined with custom harness IDs", ErrInvalidOption, tok)
		}
		if err := auth.ValidateKeyID(tok); err != nil {
			return nil, err
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, targetForKeyID(tok))
	}
	return out, nil
}

func targetForKeyID(keyID string) SelectionTarget {
	if _, isStd := StandardHarnessByID(keyID); isStd {
		return SelectionTarget{KeyID: keyID, Harness: keyID}
	}
	return SelectionTarget{KeyID: keyID, Harness: "custom"}
}

// PromptSelection displays detected harnesses to out and prompts on in for which
// detected harnesses (and optional custom harness IDs) should receive keypairs.
// Callers (such as ResolveIntent) MUST enforce the strict allowPrompt gate
// (stdinIsTTY && stdoutIsTTY && !nonInteractive && !json && !dryRun) before
// invoking PromptSelection so unattended invocations never read ordinary stdin.
func PromptSelection(in io.Reader, out io.Writer, detected []DetectedHarness, isTTY bool) ([]SelectionTarget, error) {
	if in == nil {
		return nil, fmt.Errorf("%w: nil input stream", ErrSelectionCancelled)
	}
	if out == nil {
		out = io.Discard
	}

	maxAttempts := 1
	if isTTY {
		maxAttempts = maxTTYAttempts
	}

	var selected []SelectionTarget
	if len(detected) > 0 {
		fmt.Fprintln(out, "Detected agent harnesses on this host:")
		for i, d := range detected {
			fmt.Fprintf(out, "  [%d] %-12s (%s)  [%s]\n", i+1, d.KeyID, d.Name, formatProbeSummary(d))
		}
		fmt.Fprintln(out)

		var err error
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			fmt.Fprint(out, "Select detected harnesses to authorize [comma-separated numbers/names, 'all', or 'none']: ")
			line, readErr := readLineNoOverread(in, maxPromptLineBytes)
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					return nil, fmt.Errorf("%w: interactive input ended before selection (pass --harnesses or --all-detected with --non-interactive)", ErrSelectionCancelled)
				}
				return nil, readErr
			}
			selected, err = ParseDetectedSelection(line, detected)
			if err == nil {
				break
			}
			if attempt == maxAttempts {
				return nil, err
			}
			fmt.Fprintf(out, "Invalid selection: %v\n", err)
		}

		// Optional second prompt for arbitrary custom harness IDs.
		var custom []SelectionTarget
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			fmt.Fprint(out, "Additional custom harness IDs to authorize [comma-separated, press Enter to skip]: ")
			line, readErr := readLineNoOverread(in, maxPromptLineBytes)
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					// Piped single-line selection (e.g. "1,3\n") cleanly skips optional custom IDs.
					fmt.Fprintln(out)
					break
				}
				return nil, readErr
			}
			custom, err = ParseCustomHarnesses(line)
			if err == nil {
				break
			}
			if attempt == maxAttempts {
				return nil, err
			}
			fmt.Fprintf(out, "Invalid custom harness ID: %v\n", err)
		}

		return mergeSelectionTargets(selected, custom), nil
	}

	fmt.Fprintln(out, "No standard agent harnesses were detected on this host.")
	fmt.Fprintln(out)

	var custom []SelectionTarget
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		fmt.Fprint(out, "Enter custom harness ID(s) to authorize [comma-separated, or 'none']: ")
		line, readErr := readLineNoOverread(in, maxPromptLineBytes)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil, fmt.Errorf("%w: interactive input ended before selection (pass --harnesses <id,...> with --non-interactive)", ErrSelectionCancelled)
			}
			return nil, readErr
		}
		custom, err = ParseCustomHarnesses(line)
		if err == nil {
			break
		}
		if attempt == maxAttempts {
			return nil, err
		}
		fmt.Fprintf(out, "Invalid custom harness ID: %v\n", err)
	}
	return custom, nil
}

func formatProbeSummary(d DetectedHarness) string {
	parts := make([]string, 0, 2)
	if d.BinaryPath != "" {
		parts = append(parts, "binary: "+d.BinaryPath)
	}
	if len(d.ConfigDirs) > 0 {
		parts = append(parts, "config: "+strings.Join(d.ConfigDirs, ", "))
	} else if d.ConfigDir != "" {
		parts = append(parts, "config: "+d.ConfigDir)
	}
	if len(parts) == 0 {
		return "detected"
	}
	return strings.Join(parts, ", ")
}

func mergeSelectionTargets(lists ...[]SelectionTarget) []SelectionTarget {
	seen := make(map[string]struct{})
	out := make([]SelectionTarget, 0)
	for _, list := range lists {
		for _, item := range list {
			if _, dup := seen[item.KeyID]; dup {
				continue
			}
			seen[item.KeyID] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

// readLineNoOverread reads one newline-terminated line byte-by-byte without
// buffering past '\n' so a subsequent no-echo TTY password read on the same FD
// never loses pre-buffered bytes.
func readLineNoOverread(r io.Reader, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		maxBytes = maxPromptLineBytes
	}
	var one [1]byte
	buf := make([]byte, 0, 64)
	for {
		n, err := r.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				break
			}
			if len(buf) >= maxBytes {
				return "", fmt.Errorf("%w: input line exceeds %d bytes", ErrInvalidOption, maxBytes)
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) == 0 {
					return "", io.EOF
				}
				break
			}
			return "", err
		}
	}
	line := strings.TrimSuffix(string(buf), "\r")
	return line, nil
}
