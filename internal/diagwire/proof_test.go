package diagwire

import (
	"context"
	"crypto/sha256"
	"testing"
)

func TestClientProofWireFormat(t *testing.T) {
	hash := sha256.Sum256([]byte("{}"))
	nonce, err := SolvePoW(context.Background(), "test", hash, DefaultPoWBits)
	if err != nil || nonce != "60239" {
		t.Fatalf("proof vector: nonce=%q err=%v", nonce, err)
	}
	if _, err := SolvePoW(context.Background(), "test", hash, 256); err == nil {
		t.Fatal("accepted unexpected challenge difficulty")
	}
}

func TestHasLeadingZeroBitsBounds(t *testing.T) {
	for _, tc := range []struct {
		digest []byte
		bits   int
		want   bool
	}{
		{nil, -1, false}, {nil, 0, true}, {nil, 1, false},
		{[]byte{0}, -8, false}, {[]byte{0}, 8, true}, {[]byte{0}, 9, false},
		{[]byte{0, 1}, 15, true}, {[]byte{0, 1}, 16, false},
	} {
		if got := HasLeadingZeroBits(tc.digest, tc.bits); got != tc.want {
			t.Errorf("HasLeadingZeroBits(%x, %d) = %v, want %v", tc.digest, tc.bits, got, tc.want)
		}
	}
}
