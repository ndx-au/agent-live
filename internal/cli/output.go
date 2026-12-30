package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// OutputFormat selects machine-readable JSON or concise human output (FR-18).
type OutputFormat string

const (
	FormatJSON  OutputFormat = "json"
	FormatHuman OutputFormat = "human"
)

func resolveOutputFormat(jsonFlag, humanFlag bool, stdoutIsTTY bool) (OutputFormat, error) {
	if jsonFlag && humanFlag {
		return "", errors.New("conflicting flags: --json and --human cannot both be combined")
	}
	if jsonFlag {
		return FormatJSON, nil
	}
	if humanFlag {
		return FormatHuman, nil
	}
	if stdoutIsTTY {
		return FormatHuman, nil
	}
	return FormatJSON, nil
}

func writeJSON(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}
