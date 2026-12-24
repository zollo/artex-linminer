package db

// Content-defined chunking (Gear-hash CDC) for content-addressed storage of the
// large, highly-redundant llm_records payloads.
//
// Successive LLM calls within one task re-send the whole growing conversation, so
// call N+1's request is call N's request plus a little more — an O(N^2) blow-up when
// each call's full prompt is stored inline (the measured cause of avg request size
// climbing 67 KB -> 369 KB as tasks run longer). Splitting a payload at *content-defined*
// boundaries (a boundary is chosen by the data around it, not by a fixed offset) means
// two payloads that share a long common prefix share their leading chunks *exactly* —
// identical bytes hash to the same chunk — so each distinct chunk is stored once.
//
// Correctness is independent of the chunking parameters: concatenating a payload's
// chunks in order always reproduces the payload byte-for-byte (see TestCDCRoundTrip).
// The parameters only affect dedup efficiency. Pure standard library — no new dependency
// (the chunker is ~60 lines; it does not pull in a chunking library).

const (
	cdcMinSize = 2 * 1024  // no cut is taken before this many bytes into a chunk
	cdcMaxSize = 64 * 1024 // a chunk is force-cut at this size even with no boundary
	// cdcMask makes a boundary roughly every 1/(2^bits) bytes. 13 bits -> ~8 KiB
	// average chunk, between min and max. Lower = more, smaller chunks = finer dedup
	// but more rows in the chunk store; 8 KiB is a reasonable balance for prompt text.
	cdcMaskBits = 13
	cdcMask     = (uint64(1) << cdcMaskBits) - 1
)

// cdcGear is the Gear-hash substitution table: one 64-bit value per byte value. It is
// generated deterministically from a fixed seed at init so chunk boundaries — and thus
// the content hashes that key the store — are identical across builds and machines.
var cdcGear [256]uint64

func init() {
	// splitmix64 over a fixed seed: a well-mixed, reproducible fill.
	x := uint64(0x9E3779B97F4A7C15)
	for i := range cdcGear {
		x += 0x9E3779B97F4A7C15
		z := x
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z ^= z >> 31
		cdcGear[i] = z
	}
}

// cdcChunk splits data into content-defined chunks. The returned slices are sub-slices
// of data (no copy); a caller that stores them past the lifetime of data must copy.
// Concatenating the result in order yields data exactly. Empty input yields no chunks.
func cdcChunk(data []byte) [][]byte {
	if len(data) == 0 {
		return nil
	}
	var chunks [][]byte
	start := 0
	n := len(data)
	for start < n {
		end := cdcNextBoundary(data[start:])
		chunks = append(chunks, data[start:start+end])
		start += end
	}
	return chunks
}

// cdcNextBoundary returns the length of the first chunk of buf: the offset of the next
// content-defined boundary, bounded by [cdcMinSize, cdcMaxSize] and clamped to len(buf).
func cdcNextBoundary(buf []byte) int {
	n := len(buf)
	if n <= cdcMinSize {
		return n
	}
	max := cdcMaxSize
	if n < max {
		max = n
	}
	var h uint64
	for i := 0; i < max; i++ {
		h = (h << 1) + cdcGear[buf[i]]
		// No boundary is accepted before cdcMinSize, so tiny chunks never form.
		if i+1 >= cdcMinSize && (h&cdcMask) == 0 {
			return i + 1
		}
	}
	return max
}
