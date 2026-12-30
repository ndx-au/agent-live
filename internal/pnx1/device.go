// Package pnx1 implements the pure-Go PNX1 binary Unix-stream framing codec,
// canonical UTF-8 JSON metadata validation, canonical ndi: device ID parsing,
// and continuous request-stream cancellation monitoring matching upstream
// github.com/ndx-au/ndx-ip (v3.0-draft, Apache-2.0).
package pnx1

import (
	"bytes"
	"encoding/base32"
	"errors"
	"strings"
)

// ErrDeviceID indicates a malformed or non-canonical ndx-ip device ID.
var ErrDeviceID = errors.New("invalid device ID")

const (
	deviceIDPrefix    = "ndi:"
	deviceIDLength    = 56 // "ndi:" (4) + 52 unpadded RFC 4648 base32 chars
	deviceIDRawLength = 32
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// ParseDeviceID validates a canonical ndx-ip v3.0-draft device ID and returns
// its canonical string form.
//
// A valid device ID is exactly 56 ASCII bytes: the lowercase prefix "ndi:"
// followed by 52 lowercase unpadded RFC 4648 base32 characters decoding to 32
// non-zero bytes whose canonical re-encoding matches s byte-for-byte (rejecting
// uppercase, padding, invalid characters, and non-zero trailing base32 pad bits).
func ParseDeviceID(s string) (string, error) {
	if len(s) != deviceIDLength || !strings.HasPrefix(s, deviceIDPrefix) {
		return "", ErrDeviceID
	}
	encoded := s[len(deviceIDPrefix):]
	for i := 0; i < len(encoded); i++ {
		c := encoded[i]
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return "", ErrDeviceID
		}
	}
	raw, err := base32NoPad.DecodeString(strings.ToUpper(encoded))
	if err != nil || len(raw) != deviceIDRawLength {
		return "", ErrDeviceID
	}
	var zero [deviceIDRawLength]byte
	if bytes.Equal(raw, zero[:]) {
		return "", ErrDeviceID
	}
	canonical := deviceIDPrefix + strings.ToLower(base32NoPad.EncodeToString(raw))
	if canonical != s {
		return "", ErrDeviceID
	}
	return canonical, nil
}
