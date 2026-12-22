package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Database backup/export and restore for the UI (CHECKPOINT item 2). The whole
// PostgreSQL knowledge graph is dumped with pg_dump in custom format and restored
// with pg_restore, so schema, sequences and foreign keys are handled correctly —
// far more robust than a hand-rolled serializer. The per-task task_archives
// subsystem deliberately does not fit here: it snapshots a single task's subgraph
// and excludes global tables (agents, tools, settings, llm_profiles, auth...).
//
// Jobs are tracked in memory for the lifetime of the process. A backup is a
// transient operational action, not a persistent entity like a task archive, so
// a server restart simply abandons an in-flight job and the operator re-runs it —
// no schema migration or DB-backed job table is warranted.

const (
	backupKindExport  = "export"
	backupKindRestore = "restore"

	backupStateRunning = "running"
	backupStateReady   = "ready"
	backupStateFailed  = "failed"

	backupDirName = "backups" // subdirectory of the server data dir

	// maxBackupRestoreSize caps an uploaded restore bundle. A full knowledge-graph
	// dump is far smaller than the artifact tree, so 20 GiB is comfortably generous.
	maxBackupRestoreSize       = 20 << 30
	backupMultipartOverhead    = 32 << 20
	backupErrorMaxLen          = 2000
	backupRestoreAdvisoryPhase = "ready" // UI advises a restart after a restore
)

// backupJob is the in-memory record of one export or restore operation. Only the
// exported fields are serialized to the UI; path holds the on-disk bundle (export
// output, or the staged restore upload) and never leaves the process.
type backupJob struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	State     string    `json:"state"`
	Phase     string    `json:"phase"`
	Error     string    `json:"error,omitempty"`
	Filename  string    `json:"filename,omitempty"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	path string
}

// backupRegistry holds in-flight and completed backup jobs for this process.
type backupRegistry struct {
	mu   sync.Mutex
	jobs map[string]*backupJob
}

func newBackupRegistry() *backupRegistry {
	return &backupRegistry{jobs: map[string]*backupJob{}}
}

func (r *backupRegistry) add(j *backupJob) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.jobs[j.ID] = j
}

// get returns a copy of the job so callers read a consistent snapshot without
// racing the worker goroutine that mutates the stored job in place.
func (r *backupRegistry) get(id string) (backupJob, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return backupJob{}, false
	}
	return *j, true
}

func (r *backupRegistry) update(id string, fn func(*backupJob)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if j, ok := r.jobs[id]; ok {
		fn(j)
		j.UpdatedAt = time.Now()
	}
}

func (s *Server) failBackup(id, msg string) {
	s.backups.update(id, func(j *backupJob) {
		j.State = backupStateFailed
		j.Phase = "failed"
		j.Error = truncateBackupError(msg)
	})
}

// startDatabaseBackup enqueues a pg_dump of the whole database and returns the job.
func (s *Server) startDatabaseBackup(w http.ResponseWriter, r *http.Request) {
	if _, err := exec.LookPath("pg_dump"); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "pg_dump is not available on the server. The Docker image ships it; a local install needs the postgresql-client package (version 16).")
		return
	}
	if s.pgDSN == "" {
		writeErr(w, http.StatusServiceUnavailable, "database connection is not configured")
		return
	}
	dir, err := s.ensureBackupDir()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	filename := "artex-backup-" + time.Now().Format("20060102-150405") + ".dump"
	now := time.Now()
	job := &backupJob{
		ID:        backupID(),
		Kind:      backupKindExport,
		State:     backupStateRunning,
		Phase:     "starting",
		Filename:  filename,
		CreatedAt: now,
		UpdatedAt: now,
		path:      filepath.Join(dir, filename),
	}
	s.backups.add(job)
	go s.runBackupExport(job.ID, s.pgDSN, job.path)
	snap, _ := s.backups.get(job.ID)
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) runBackupExport(id, dsn, outPath string) {
	s.backups.update(id, func(j *backupJob) { j.Phase = "dumping" })
	connArgs, env, err := pgConnFromDSN(dsn)
	if err != nil {
		s.failBackup(id, "invalid database DSN: "+err.Error())
		return
	}
	args := append([]string{"--format=custom", "--no-owner", "--no-privileges", "--file=" + outPath}, connArgs...)
	cmd := exec.CommandContext(s.ctx, "pg_dump", args...)
	cmd.Env = env
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.Remove(outPath) // drop the partial dump
		s.failBackup(id, backupCmdError(err, stderr.String()))
		return
	}
	var size int64
	if fi, statErr := os.Stat(outPath); statErr == nil {
		size = fi.Size()
	}
	s.backups.update(id, func(j *backupJob) {
		j.State = backupStateReady
		j.Phase = "ready"
		j.Size = size
	})
}

// getDatabaseBackup returns the current state of a backup/restore job for polling.
func (s *Server) getDatabaseBackup(w http.ResponseWriter, r *http.Request) {
	job, ok := s.backups.get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "backup job not found")
		return
	}
	writeJSON(w, 200, job)
}

// downloadDatabaseBackup streams a finished export bundle to the client.
func (s *Server) downloadDatabaseBackup(w http.ResponseWriter, r *http.Request) {
	job, ok := s.backups.get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "backup job not found")
		return
	}
	if job.Kind != backupKindExport {
		writeErr(w, 400, "this job is not a database export")
		return
	}
	if job.State != backupStateReady {
		writeErr(w, http.StatusConflict, "backup is not ready to download")
		return
	}
	f, err := os.Open(job.path)
	if err != nil {
		writeErr(w, 500, "backup file is no longer available: "+err.Error())
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, job.Filename))
	http.ServeContent(w, r, job.Filename, fi.ModTime(), f)
}

// restoreDatabaseBackup accepts an uploaded dump and enqueues a pg_restore of it.
// This REPLACES the current database contents, so the UI gates it behind an
// explicit confirmation.
func (s *Server) restoreDatabaseBackup(w http.ResponseWriter, r *http.Request) {
	if _, err := exec.LookPath("pg_restore"); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "pg_restore is not available on the server. The Docker image ships it; a local install needs the postgresql-client package (version 16).")
		return
	}
	if s.pgDSN == "" {
		writeErr(w, http.StatusServiceUnavailable, "database connection is not configured")
		return
	}
	dir, err := s.ensureBackupDir()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupRestoreSize+backupMultipartOverhead)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "the uploaded backup is too large")
			return
		}
		writeErr(w, 400, "failed to parse the upload: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	hdr := files[0]
	src, err := hdr.Open()
	if err != nil {
		writeErr(w, 400, "cannot read the uploaded file: "+err.Error())
		return
	}
	defer src.Close()
	inPath := filepath.Join(dir, "restore-"+time.Now().Format("20060102-150405")+".dump")
	dst, err := os.OpenFile(inPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		writeErr(w, 500, "cannot stage the upload: "+err.Error())
		return
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		_ = os.Remove(inPath)
		writeErr(w, 500, "cannot save the upload: "+err.Error())
		return
	}
	dst.Close()
	now := time.Now()
	job := &backupJob{
		ID:        backupID(),
		Kind:      backupKindRestore,
		State:     backupStateRunning,
		Phase:     "starting",
		Filename:  filepath.Base(hdr.Filename),
		CreatedAt: now,
		UpdatedAt: now,
		path:      inPath,
	}
	s.backups.add(job)
	go s.runBackupRestore(job.ID, s.pgDSN, inPath)
	snap, _ := s.backups.get(job.ID)
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) runBackupRestore(id, dsn, inPath string) {
	defer os.Remove(inPath) // the staged upload is consumed by the restore
	s.backups.update(id, func(j *backupJob) { j.Phase = "restoring" })
	connArgs, env, err := pgConnFromDSN(dsn)
	if err != nil {
		s.failBackup(id, "invalid database DSN: "+err.Error())
		return
	}
	// --single-transaction makes the restore all-or-nothing: a failure rolls back
	// and leaves the existing database untouched. --clean --if-exists replaces the
	// current objects with the dump's.
	args := append([]string{"--clean", "--if-exists", "--no-owner", "--no-privileges", "--single-transaction"}, connArgs...)
	args = append(args, inPath)
	cmd := exec.CommandContext(s.ctx, "pg_restore", args...)
	cmd.Env = env
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		s.failBackup(id, backupCmdError(err, stderr.String()))
		return
	}
	s.backups.update(id, func(j *backupJob) {
		j.State = backupStateReady
		j.Phase = backupRestoreAdvisoryPhase
	})
}

func (s *Server) ensureBackupDir() (string, error) {
	dir := filepath.Join(s.m.dir, backupDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create backup directory: %w", err)
	}
	return dir, nil
}

// pgConnFromDSN splits a postgres:// DSN into non-secret connection flags for
// pg_dump/pg_restore and an environment carrying the password. The password goes
// in the environment (readable only by the process's own uid) rather than argv
// (world-readable via /proc), so an unprivileged agent on the same host cannot
// read the database credentials from the running dump command.
func pgConnFromDSN(dsn string) (args []string, env []string, err error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, nil, err
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return nil, nil, fmt.Errorf("unsupported DSN scheme %q", u.Scheme)
	}
	if h := u.Hostname(); h != "" {
		args = append(args, "--host="+h)
	}
	if p := u.Port(); p != "" {
		args = append(args, "--port="+p)
	}
	if user := u.User.Username(); user != "" {
		args = append(args, "--username="+user)
	}
	if dbName := strings.TrimPrefix(u.Path, "/"); dbName != "" {
		args = append(args, "--dbname="+dbName)
	}
	env = os.Environ()
	if pass, ok := u.User.Password(); ok && pass != "" {
		env = append(env, "PGPASSWORD="+pass)
	}
	if sslmode := u.Query().Get("sslmode"); sslmode != "" {
		env = append(env, "PGSSLMODE="+sslmode)
	}
	return args, env, nil
}

func backupCmdError(err error, stderr string) string {
	if msg := strings.TrimSpace(stderr); msg != "" {
		return truncateBackupError(msg)
	}
	return err.Error()
}

func truncateBackupError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > backupErrorMaxLen {
		return s[:backupErrorMaxLen] + "…(truncated)"
	}
	return s
}

func backupID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
