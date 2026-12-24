package db

import (
	"database/sql"
	"errors"
)

// Phase B of the storage-efficiency design: the DB side of task workspace scratch
// compaction. The scratch_compacted_at column (migration 0049) is the authoritative
// marker for whether a terminal task's on-disk working directory has been packaged to
// cold storage and removed from the live volume. The filesystem work and the crash-safe
// ordering live in the server package (scratch_compact.go); this file only reads and
// flips the marker and selects eligible tasks.

// TasksEligibleForScratchCompaction returns up to limit ids of terminal tasks whose
// workspace scratch may be compacted: the same idle/terminal/not-pinned gate the
// auto-archive sweeper uses, plus "not already compacted" and "not already archived"
// (an archived task's workspace is gone, moved into its archive package). Returns nil
// when olderThanDays < 1 (the feature is off). Mirrors TasksEligibleForAutoArchive;
// completed_at is the idle-since timestamp (stamped once on the terminal transition and
// not moved by later writes).
func (d *DB) TasksEligibleForScratchCompaction(olderThanDays, limit int) ([]int64, error) {
	if olderThanDays < 1 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT t.id
  FROM tasks t
 WHERE t.deleted_at IS NULL
   AND t.status IN ('done','failed','timeout')
   AND t.completed_at IS NOT NULL
   AND t.completed_at < now() - make_interval(days => $1)
   AND t.pinned_at IS NULL
   AND t.scratch_compacted_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM task_archives a WHERE a.task_id = t.id)
 ORDER BY t.completed_at
 LIMIT $2`, olderThanDays, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ScratchCompactedTaskIDs returns every task currently marked scratch-compacted. The
// startup reconciler uses it to finish or roll back a compaction/rehydration that a
// crash interrupted. Deleted tasks are excluded (their files are handled by the
// task-file delete/recovery path, not here).
func (d *DB) ScratchCompactedTaskIDs() ([]int64, error) {
	rows, err := d.Query(`SELECT id FROM tasks WHERE scratch_compacted_at IS NOT NULL AND deleted_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// TaskScratchCompacted reports whether the task's workspace is currently in cold form.
// A missing task reports false (nothing to rehydrate).
func (d *DB) TaskScratchCompacted(id int64) (bool, error) {
	var compacted bool
	err := d.QueryRow(`SELECT scratch_compacted_at IS NOT NULL FROM tasks WHERE id = $1`, id).Scan(&compacted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return compacted, err
}

// MarkTaskScratchCompacted records intent-to-compact: it is set only after a verified
// cold tarball exists and before the live workspace is removed, so the marker never
// claims a compaction that has no backing copy.
func (d *DB) MarkTaskScratchCompacted(id int64) error {
	_, err := d.Exec(`UPDATE tasks SET scratch_compacted_at = now() WHERE id = $1`, id)
	return err
}

// ClearTaskScratchCompacted records intent-to-rehydrate: it is cleared after the cold
// tarball is unpacked and before the live workspace is put back, so a crash mid-restore
// still has the tarball to finish from.
func (d *DB) ClearTaskScratchCompacted(id int64) error {
	_, err := d.Exec(`UPDATE tasks SET scratch_compacted_at = NULL WHERE id = $1`, id)
	return err
}
