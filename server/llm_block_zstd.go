package server

import (
	"log"
	"time"
)

const (
	// llmBlockZstdSweepInterval is how often the block-zstd compaction pass runs. Blocks are
	// created by the dedup pass, so a sub-hour cadence keeps newly-deduped blocks compressed
	// not long after they appear; a settings change is picked up on the next tick.
	llmBlockZstdSweepInterval = 20 * time.Minute
	// llmBlockZstdBatchSize is how many candidate blocks one call examines (each compression
	// and the resulting UPDATE is a small autocommit transaction inside CompressLLMBlocksBatch).
	llmBlockZstdBatchSize = 500
	// llmBlockZstdMaxBatchesPerSweep caps work per sweep so a large backlog drains over several
	// ticks instead of monopolizing the DB. With a cursor advancing by hash, one sweep walks up
	// to this many batches of the raw-block set before yielding.
	llmBlockZstdMaxBatchesPerSweep = 40
	// llmBlockZstdBatchPause lets autovacuum breathe between batches.
	llmBlockZstdBatchPause = 200 * time.Millisecond
)

// startLLMBlockZstdSweeper runs the background block-zstd compaction loop (Phase C of the
// storage-efficiency design). The whole feature is off while LLMBlockZstdEnabled() is false
// (the default): blocks stay in their raw Phase-D form and this loop does nothing. When on,
// it zstd-compacts aged raw blocks in place (only where zstd is strictly smaller), reclaiming
// a further ~1.4-1.6x over the TOAST-LZ4 the raw blocks already get. It is strictly off the
// write path, and the reader decodes transparently, so enabling or pausing it never affects
// an LLM call or a reader. Shares s.archiveWG/s.ctx with the other sweepers so shutdown
// drains them together.
func (s *Server) startLLMBlockZstdSweeper() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.archiveWG.Go(func() {
		ticker := time.NewTicker(llmBlockZstdSweepInterval)
		defer ticker.Stop()
		for {
			s.sweepLLMBlockZstdOnce()
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// sweepLLMBlockZstdOnce zstd-compacts a bounded number of raw blocks, walking the raw-block
// set by hash cursor so one sweep makes full progress through it. No-op when disabled. Errors
// are logged, never fatal; the work resumes next sweep (a block already compacted is never
// re-selected, so the pass is idempotent and resumable). Stops early on shutdown or when a
// batch comes back short (no raw candidates remain past the cursor).
func (s *Server) sweepLLMBlockZstdOnce() {
	if s.ctx.Err() != nil {
		return
	}
	if !s.m.LLMBlockZstdEnabled() {
		return // compaction disabled
	}

	var cursor []byte
	var scannedTotal, compressedTotal int
	for i := 0; i < llmBlockZstdMaxBatchesPerSweep; i++ {
		if s.ctx.Err() != nil {
			return
		}
		scanned, compressed, last, err := s.m.pg.CompressLLMBlocksBatch(cursor, llmBlockZstdBatchSize)
		if err != nil {
			log.Printf("[llm-block-zstd] compact: %v", err)
			return
		}
		scannedTotal += scanned
		compressedTotal += compressed
		cursor = last
		if scanned < llmBlockZstdBatchSize {
			break // no more raw candidates past the cursor
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(llmBlockZstdBatchPause):
		}
	}

	if compressedTotal > 0 {
		log.Printf("[llm-block-zstd] compacted %d of %d raw block(s) examined", compressedTotal, scannedTotal)
	}
}
