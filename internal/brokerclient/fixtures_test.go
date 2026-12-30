package brokerclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type protocolFixture struct {
	Kind    string          `json:"kind"`
	Valid   bool            `json:"valid"`
	Payload json.RawMessage `json:"payload"`
}

type errorFixture struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

func TestPinnedProtocolFixtures(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("testdata", "protocol.json"))
	if err != nil {
		t.Fatalf("read testdata/protocol.json: %v", err)
	}

	var cases []protocolFixture
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("unmarshal testdata/protocol.json: %v", err)
	}
	if len(cases) != 28 {
		t.Fatalf("fixture count = %d, want 28", len(cases))
	}

	expectedKinds := []string{
		"identity",
		"resolve",
		"verify",
		"verified",
		"call_c1",
		"call_c2",
		"response",
		"error",
	}
	seen := make(map[string][2]bool, len(expectedKinds))
	validCount := 0
	invalidCount := 0

	for i, tc := range cases {
		tc := tc
		t.Run(tc.Kind+"_"+validLabel(tc.Valid)+"_"+itoa(i), func(t *testing.T) {
			var (
				gotValid bool
				decoded  any
			)

			switch tc.Kind {
			case "identity":
				var v Summary
				if err := decodeStrictJSON(tc.Payload, &v); err == nil && v.Validate() == nil {
					gotValid = true
					decoded = v
				}
			case "resolve":
				var v Discovery
				if err := decodeStrictJSON(tc.Payload, &v); err == nil && v.Validate() == nil {
					gotValid = true
					decoded = v
				}
			case "verify":
				var v VerifyRequest
				if err := decodeStrictJSON(tc.Payload, &v); err == nil && v.Validate() == nil {
					gotValid = true
					decoded = v
				}
			case "verified":
				var v VerifiedService
				if err := decodeStrictJSON(tc.Payload, &v); err == nil {
					gotValid = true
					decoded = v
				}
			case "call_c1":
				var v Call
				if err := decodeStrictJSON(tc.Payload, &v); err == nil && v.Validate() == nil && v.Consequence == ConsequenceRead {
					gotValid = true
					decoded = v
				}
			case "call_c2":
				var v Call
				if err := decodeStrictJSON(tc.Payload, &v); err == nil && v.Validate() == nil && v.Consequence == ConsequenceWrite {
					gotValid = true
					decoded = v
				}
			case "response":
				var v Response
				if err := decodeStrictJSON(tc.Payload, &v); err == nil && v.Validate() == nil {
					gotValid = true
					decoded = v
				}
			case "error":
				var v errorFixture
				if err := decodeStrictJSON(tc.Payload, &v); err == nil && ValidErrorResponse(v.Status, v.Body) {
					gotValid = true
					decoded = v
					// Confirm ParseErrorResponse produces a typed *BrokerError with exact status and code.
					parsedErr := ParseErrorResponse(v.Status, []byte(v.Body))
					var be *BrokerError
					if !errors.As(parsedErr, &be) {
						t.Fatalf("ParseErrorResponse(%d, %q) = %T (%v), want *BrokerError", v.Status, v.Body, parsedErr, parsedErr)
					}
					wantCode := ErrorCode(strings.TrimSuffix(v.Body, "\n"))
					if be.HTTPStatus != v.Status || be.Code != wantCode {
						t.Fatalf("BrokerError = (%d, %q), want (%d, %q)", be.HTTPStatus, be.Code, v.Status, wantCode)
					}
				} else if err == nil {
					// Invalid error pairs MUST fail closed in ParseErrorResponse as ErrProtocol (never *BrokerError).
					parsedErr := ParseErrorResponse(v.Status, []byte(v.Body))
					if !errors.Is(parsedErr, ErrProtocol) {
						t.Fatalf("invalid error pair (%d, %q) returned %v, want ErrProtocol", v.Status, v.Body, parsedErr)
					}
					var be *BrokerError
					if errors.As(parsedErr, &be) {
						t.Fatalf("invalid error pair (%d, %q) unexpectedly matched *BrokerError: %+v", v.Status, v.Body, be)
					}
				}
			default:
				t.Fatalf("unknown fixture kind %q", tc.Kind)
			}

			if gotValid != tc.Valid {
				t.Fatalf("kind=%s valid=%v, want %v (payload=%s)", tc.Kind, gotValid, tc.Valid, string(tc.Payload))
			}

			if gotValid {
				marshaled, err := json.Marshal(decoded)
				if err != nil {
					t.Fatalf("marshal round-trip: %v", err)
				}
				var wantObj, gotObj any
				if err := json.Unmarshal(tc.Payload, &wantObj); err != nil {
					t.Fatalf("unmarshal expected payload: %v", err)
				}
				if err := json.Unmarshal(marshaled, &gotObj); err != nil {
					t.Fatalf("unmarshal round-tripped payload: %v", err)
				}
				if !reflect.DeepEqual(wantObj, gotObj) {
					t.Fatalf("wire shape drift on round-trip:\n got: %s\nwant: %s", string(marshaled), string(tc.Payload))
				}
			}
		})

		flags := seen[tc.Kind]
		if tc.Valid {
			flags[0] = true
			validCount++
		} else {
			flags[1] = true
			invalidCount++
		}
		seen[tc.Kind] = flags
	}

	if validCount != 16 || invalidCount != 12 {
		t.Fatalf("fixture split = (%d valid, %d invalid), want (16 valid, 12 invalid)", validCount, invalidCount)
	}
	for _, kind := range expectedKinds {
		if seen[kind] != [2]bool{true, true} {
			t.Errorf("incomplete valid/invalid coverage for fixture kind %q: %v", kind, seen[kind])
		}
	}
}

func TestPinAttributionAndChecksum(t *testing.T) {
	t.Parallel()

	protocolBytes, err := os.ReadFile(filepath.Join("testdata", "protocol.json"))
	if err != nil {
		t.Fatalf("read testdata/protocol.json: %v", err)
	}
	sum := sha256.Sum256(protocolBytes)
	gotSHA := hex.EncodeToString(sum[:])

	pinBytes, err := os.ReadFile(filepath.Join("testdata", "PIN.txt"))
	if err != nil {
		t.Fatalf("read testdata/PIN.txt: %v", err)
	}
	pin := string(pinBytes)

	requiredSubstrings := []string{
		"github.com/ndx-au/ndx-ip",
		"broker/testdata/protocol.json",
		"Apache-2.0",
		"842faee5bfa3ffd6d369942f0d9cd421813ec74e",
		gotSHA,
	}
	for _, req := range requiredSubstrings {
		if !strings.Contains(pin, req) {
			t.Errorf("PIN.txt missing required attribution %q", req)
		}
	}

	// SEC-06 hygiene guard: ensure PIN.txt contains no absolute local filesystem
	// paths (tokens starting with '/' other than the /broker/v1/* protocol route,
	// or Windows drive prefixes) and is pure printable ASCII.
	for _, field := range strings.Fields(pin) {
		if strings.HasPrefix(field, "/") && field != "/broker/v1/*" {
			t.Errorf("PIN.txt contains unexpected absolute path token %q", field)
		}
		if len(field) >= 3 && field[1] == ':' && (field[2] == '\\' || field[2] == '/') {
			t.Errorf("PIN.txt contains unexpected drive-prefixed path token %q", field)
		}
	}
	for i := range len(pinBytes) {
		b := pinBytes[i]
		if b != '\n' && b != '\t' && (b < 0x20 || b > 0x7e) {
			t.Errorf("PIN.txt contains non-ASCII or control byte 0x%02x at offset %d", b, i)
		}
	}
}

func TestAllUpstreamErrorCodeMatrix(t *testing.T) {
	t.Parallel()

	codes := AllErrorCodes()
	if len(codes) != 15 {
		t.Fatalf("len(AllErrorCodes()) = %d, want 15", len(codes))
	}

	allStatuses := []int{
		http.StatusForbidden,
		http.StatusRequestEntityTooLarge,
		http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusBadRequest,
		http.StatusInternalServerError,
	}

	for _, code := range codes {
		parsed, ok := ParseErrorCode(string(code))
		if !ok || parsed != code {
			t.Fatalf("ParseErrorCode(%q) = (%q, %v), want (%q, true)", code, parsed, ok, code)
		}
		for _, status := range allStatuses {
			want := false
			switch code {
			case CodeStale:
				want = status == http.StatusServiceUnavailable
			case CodeUnavailable:
				want = status == http.StatusServiceUnavailable || status == http.StatusBadGateway
			case CodeLimit:
				want = status == http.StatusRequestEntityTooLarge || status == http.StatusTooManyRequests
			default:
				want = status == http.StatusForbidden
			}

			got := ValidStatusCodePair(status, code)
			if got != want {
				t.Errorf("ValidStatusCodePair(%d, %s) = %v, want %v", status, code, got, want)
			}
			gotBody := ValidErrorResponse(status, string(code)+"\n")
			if gotBody != want {
				t.Errorf("ValidErrorResponse(%d, %q) = %v, want %v", status, string(code)+"\n", gotBody, want)
			}
			// Missing trailing newline must fail strict ValidErrorResponse.
			if ValidErrorResponse(status, string(code)) {
				t.Errorf("ValidErrorResponse(%d, %q) unexpectedly accepted missing newline", status, string(code))
			}
		}
	}
}

func validLabel(v bool) string {
	if v {
		return "valid"
	}
	return "invalid"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
