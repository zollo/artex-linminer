package db

import (
	"bytes"
	"crypto/sha256"
	"math/rand"
	"testing"
)

// The one invariant that must never break: concatenating a payload's chunks in order
// reproduces the payload byte-for-byte. llm_records is an audit trail — a lossy round
// trip would corrupt the reasoning record.
func TestCDCRoundTrip(t *testing.T) {
	cases := map[string][]byte{
		"empty":        {},
		"tiny":         []byte("x"),
		"below-min":    bytes.Repeat([]byte("ab"), 100),            // < cdcMinSize
		"exactly-min":  bytes.Repeat([]byte("z"), cdcMinSize),      // == cdcMinSize
		"over-min":     bytes.Repeat([]byte("q"), cdcMinSize+1),    // forces the boundary scan
		"large-random": randBytes(1 << 20),                         // 1 MiB, many chunks
		"over-max":     bytes.Repeat([]byte("k"), cdcMaxSize*3+17), // several forced max cuts
	}
	for name, data := range cases {
		chunks := cdcChunk(data)
		var joined []byte
		for _, c := range chunks {
			joined = append(joined, c...)
		}
		if !bytes.Equal(joined, data) {
			t.Fatalf("%s: round trip mismatch (len got %d want %d)", name, len(joined), len(data))
		}
		// No chunk may exceed the max; none but a final short chunk may be below min.
		for i, c := range chunks {
			if len(c) > cdcMaxSize {
				t.Errorf("%s: chunk %d len %d exceeds max %d", name, i, len(c), cdcMaxSize)
			}
			if len(c) < cdcMinSize && i != len(chunks)-1 {
				t.Errorf("%s: non-final chunk %d len %d below min %d", name, i, len(c), cdcMinSize)
			}
		}
	}
}

// Determinism: the same bytes always chunk identically (content hashes must be stable).
func TestCDCDeterministic(t *testing.T) {
	data := randBytes(512 * 1024)
	a, b := cdcChunk(data), cdcChunk(data)
	if len(a) != len(b) {
		t.Fatalf("chunk counts differ: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			t.Fatalf("chunk %d differs between runs", i)
		}
	}
}

// The whole point: two payloads that share a long common prefix share their leading
// chunks exactly, so a content-addressed store keeps one copy. This models call N+1
// re-sending call N's whole conversation plus one more turn.
func TestCDCSharedPrefixDedups(t *testing.T) {
	base := randBytes(400 * 1024)
	grown := append(append([]byte{}, base...), randBytes(20*1024)...)

	baseHashes := hashChunks(cdcChunk(base))
	grownHashes := hashChunks(cdcChunk(grown))

	shared := 0
	grownSet := map[[32]byte]bool{}
	for _, h := range grownHashes {
		grownSet[h] = true
	}
	for _, h := range baseHashes {
		if grownSet[h] {
			shared++
		}
	}
	// The appended tail can only perturb the last boundary or two of the shared prefix,
	// so the overwhelming majority of base's chunks must reappear verbatim in grown.
	if shared < len(baseHashes)-2 {
		t.Fatalf("shared chunks = %d of %d; expected nearly all to dedup", shared, len(baseHashes))
	}
}

func hashChunks(chunks [][]byte) [][32]byte {
	out := make([][32]byte, len(chunks))
	for i, c := range chunks {
		out[i] = sha256.Sum256(c)
	}
	return out
}

func randBytes(n int) []byte {
	r := rand.New(rand.NewSource(1)) //nolint:gosec // deterministic test fixture, not security
	b := make([]byte, n)
	r.Read(b)
	return b
}
