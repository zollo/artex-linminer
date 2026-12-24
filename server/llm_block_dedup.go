package server

import (
	"log"
	"time"
)

const (
	// llmBlockDedupSweepInterval is how often the dedup sweeper runs. The llm_records
	// inflow is continuous, so a sub-hour cadence keeps the live table close to its
	// deduped steady state; a settings change is picked up on the next tick.
	llmBlockDedupSweepInterval = 15 * time.Minute
	// llmBlockDedupMinAgeMinutes leaves the most recent rows inline. A live task's latest
	// calls are the ones most likely to be read right now, and converting them buys little
	// (their shared context is re-stored by the NEXT call, which is still inline too).
	llmBlockDedupMinAgeMinutes = 60
	// llmBlockDedupBatchSize is how many rows one dedup pass converts (each its own small
	// transaction inside DedupLLMRecordsBatch).
	llmBlockDedupBatchSize = 500
	// llmBlockDedupMaxBatchesPerSweep caps conversion work per sweep so a large backlog
	// drains over several ticks instead of monopolizing the DB.
	llmBlockDedupMaxBatchesPerSweep = 40
	// llmBlockGCBatchSize / llmBlockGCMaxBatchesPerSweep bound the mark-and-sweep GC that
	// reclaims blocks no record references (orphaned by prune, task delete, or re-dedup).
	llmBlockGCBatchSize          = 2000
	llmBlockGCMaxBatchesPerSweep = 20
	// llmBlockDedupBatchPause lets autovacuum breathe between batches.
	llmBlockDedupBatchPause = 200 * time.Millisecond
)

// startLLMBlockDedupSweeper runs the background llm_records block-dedup loop (Phases D+E
// of the storage-efficiency design). The whole feature is off while LLMBlockDedupEnabled()
// is false (the default): the recorder keeps writing payloads inline and this loop does
// nothing. When on, it converts aged inline rows into content-addressed blocks (so the
// shared conversation prefix re-sent on every call is stored once) and GCs orphaned blocks.
// It is strictly off the write path, so enabling/pausing it never affects an LLM call.
// Shares s.archiveWG/s.ctx with the other sweepers so shutdown drains them together.
func (s *Server) startLLMBlockDedupSweeper() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.archiveWG.Go(func() {
		ticker := time.NewTicker(llmBlockDedupSweepInterval)
		defer ticker.Stop()
		for {
			s.sweepLLMBlockDedupOnce()
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// sweepLLMBlockDedupOnce converts a bounded number of aged inline rows to block form and
// then reclaims orphaned blocks, both in small batches. No-op when disabled. Errors are
// logged, never fatal; the work resumes next sweep. Stops early on shutdown or when a
// batch comes back short (the backlog is drained to within one batch).
func (s *Server) sweepLLMBlockDedupOnce() {
	if s.ctx.Err() != nil {
		return
	}
	if !s.m.LLMBlockDedupEnabled() {
		return // dedup disabled
	}

	var converted int
	for i := 0; i < llmBlockDedupMaxBatchesPerSweep; i++ {
		if s.ctx.Err() != nil {
			return
		}
		n, err := s.m.pg.DedupLLMRecordsBatch(llmBlockDedupMinAgeMinutes, llmBlockDedupBatchSize)
		if err != nil {
			log.Printf("[llm-block-dedup] convert: %v", err)
			return
		}
		converted += n
		if n < llmBlockDedupBatchSize {
			break // caught up
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(llmBlockDedupBatchPause):
		}
	}

	var reclaimed int64
	for i := 0; i < llmBlockGCMaxBatchesPerSweep; i++ {
		if s.ctx.Err() != nil {
			return
		}
		n, err := s.m.pg.GCOrphanLLMBlocks(llmBlockGCBatchSize)
		if err != nil {
			log.Printf("[llm-block-dedup] gc: %v", err)
			break
		}
		reclaimed += n
		if n < llmBlockGCBatchSize {
			break
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(llmBlockDedupBatchPause):
		}
	}

	if converted > 0 || reclaimed > 0 {
		log.Printf("[llm-block-dedup] converted %d record(s) to blocks, reclaimed %d orphan block(s)", converted, reclaimed)
	}
}
