package diagwire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

const DefaultPoWBits = 18

type ChallengeResponse struct {
	Challenge string `json:"challenge"`
	Bits      int    `json:"bits"`
	ExpiresIn int    `json:"expires_in"`
}

type SubmitRequest struct {
	Challenge string          `json:"challenge"`
	Nonce     string          `json:"nonce"`
	Bundle    json.RawMessage `json:"bundle"`
}

type SubmitResponse struct {
	ReportID   string `json:"report_id"`
	Reference  string `json:"reference"`
	ReceivedAt string `json:"received_at"`
}

// SolvePoW finds a solution nonce such that SHA-256(challenge + "|" + bundleHex + "|" + nonce)
// has at least bits leading zero bits.
func SolvePoW(ctx context.Context, challenge string, bundleSHA256 [32]byte, bits int) (string, error) {
	prefix := challenge + "|" + hex.EncodeToString(bundleSHA256[:]) + "|"
	if bits != DefaultPoWBits {
		return "", errors.New("unsupported challenge difficulty")
	}
	for i := uint64(0); ; i++ {
		if i&0x3fff == 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			default:
			}
		}

		nonce := strconv.FormatUint(i, 10)
		sum := sha256.Sum256([]byte(prefix + nonce))
		if HasLeadingZeroBits(sum[:], bits) {
			return nonce, nil
		}
	}
}

// HasLeadingZeroBits checks the digest prefix shared by the client and the verifier.
// Both callers validate the challenge difficulty first.
func HasLeadingZeroBits(digest []byte, bits int) bool {
	if bits < 0 || bits > len(digest)*8 {
		return false
	}
	full := bits / 8
	rem := bits % 8
	for i := 0; i < full; i++ {
		if digest[i] != 0 {
			return false
		}
	}
	if rem > 0 {
		mask := byte(0xff << (8 - rem))
		if digest[full]&mask != 0 {
			return false
		}
	}
	return true
}
