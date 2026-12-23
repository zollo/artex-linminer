package server

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

const (
	// sandboxReleaseInterval is how often finished tasks are checked for a
	// sandbox that can go.
	sandboxReleaseInterval = 15 * time.Second
	// sandboxReleaseIdle is how long a finished task's sandbox must have been
	// unused, so follow-up chat commands in quick succession share one sandbox.
	// It is also the pause before a failed release is tried again.
	sandboxReleaseIdle = time.Minute
)

// sandboxUse is what the panel knows about one task's sandbox.
type sandboxUse struct {
	running   int           // commands in flight
	lastUse   time.Time     // end of the last command, or of a failed release
	releasing chan struct{} // non-nil while the sandbox is being released; closed at the end
}

// sandboxTracker wraps the runner client and records which tasks may have a
// sandbox. A release and a command of the same task exclude each other: a
// release never interrupts a command, and a command that arrives during one
// waits for it and then gets a fresh sandbox from the runner.
type sandboxTracker struct {
	SandboxClient
	mu   sync.Mutex
	uses map[string]*sandboxUse
}

func newSandboxTracker(client SandboxClient) *sandboxTracker {
	return &sandboxTracker{SandboxClient: client, uses: map[string]*sandboxUse{}}
}

// begin registers a command and returns the function that ends it.
func (t *sandboxTracker) begin(ctx context.Context, taskID string) (func(), error) {
	for {
		t.mu.Lock()
		u := t.uses[taskID]
		if u == nil {
			u = &sandboxUse{}
			t.uses[taskID] = u
		}
		if u.releasing == nil {
			u.running++
			t.mu.Unlock()
			return func() {
				t.mu.Lock()
				defer t.mu.Unlock()
				u.running--
				u.lastUse = time.Now()
			}, nil
		}
		released := u.releasing
		t.mu.Unlock()
		select {
		case <-released:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (t *sandboxTracker) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	end, err := t.begin(ctx, taskID)
	if err != nil {
		return sandbox.ExecResponse{}, err
	}
	defer end()
	return t.SandboxClient.Exec(ctx, taskID, req)
}

// MCP implements sandbox.MCPRunner: task-scoped MCP servers live in the task's
// sandbox too.
func (t *sandboxTracker) MCP(ctx context.Context, taskID string, req sandbox.MCPRequest) (sandbox.MCPResponse, error) {
	r, ok := t.SandboxClient.(sandbox.MCPRunner)
	if !ok {
		return sandbox.MCPResponse{}, errors.New("runner does not support task-scoped stdio MCP")
	}
	end, err := t.begin(ctx, taskID)
	if err != nil {
		return sandbox.MCPResponse{}, err
	}
	defer end()
	return r.MCP(ctx, taskID, req)
}

// Delete is the unconditional delete of the task-delete, archive and retest
// paths, which stop the task's commands themselves.
func (t *sandboxTracker) Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error) {
	resp, err := t.SandboxClient.Delete(ctx, taskID)
	if err == nil || errors.Is(err, sandbox.ErrNotFound) {
		t.mu.Lock()
		if u := t.uses[taskID]; u != nil && u.running == 0 && u.releasing == nil {
			delete(t.uses, taskID)
		}
		t.mu.Unlock()
	}
	return resp, err
}

// adopt records a sandbox an earlier panel process may have left behind.
func (t *sandboxTracker) adopt(taskID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.uses[taskID] == nil {
		t.uses[taskID] = &sandboxUse{lastUse: time.Now()}
	}
}

// release deletes the task's sandbox if there may be one, no command is using
// it and it has been unused for idle. It reports whether it deleted it.
func (t *sandboxTracker) release(ctx context.Context, taskID string, idle time.Duration) (bool, error) {
	t.mu.Lock()
	u := t.uses[taskID]
	if u == nil || u.running > 0 || u.releasing != nil || time.Since(u.lastUse) < idle {
		t.mu.Unlock()
		return false, nil
	}
	released := make(chan struct{})
	u.releasing = released
	t.mu.Unlock()

	_, err := t.SandboxClient.Delete(ctx, taskID)
	gone := errors.Is(err, sandbox.ErrNotFound)

	t.mu.Lock()
	defer t.mu.Unlock()
	u.releasing = nil
	close(released)
	if err != nil && !gone {
		u.lastUse = time.Now()
		return false, err
	}
	delete(t.uses, taskID)
	return !gone, nil
}

// startSandboxReleaser runs the loop that releases the sandbox (worker, egress
// proxy and network) of tasks that reached a terminal status. The workspace
// stays, and a follow-up on the task gets a new sandbox with its first command.
// It shares s.archiveWG and s.ctx with the other background sweepers.
func (s *Server) startSandboxReleaser() {
	tracker, ok := s.sandboxClient.(*sandboxTracker)
	if !ok || !s.sandboxRequired() {
		return
	}
	s.archiveWG.Go(func() {
		ticker := time.NewTicker(sandboxReleaseInterval)
		defer ticker.Stop()
		adopted := false
		for {
			adopted = adopted || s.adoptSandboxes(tracker)
			s.releaseFinishedSandboxes(tracker, sandboxReleaseIdle)
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// adoptSandboxes makes the tracker cover sandboxes from before this process
// started. The runner reports only how many it has, so every known task becomes
// a candidate when there is any. It returns false while the runner is
// unavailable, to be tried again.
func (s *Server) adoptSandboxes(tracker *sandboxTracker) bool {
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	h, err := tracker.Health(ctx)
	if err != nil || !h.OK {
		return false
	}
	if h.Workers > 0 {
		for _, t := range s.m.List() {
			tracker.adopt(t.ID)
		}
	}
	return true
}

// releaseFinishedSandboxes is one pass over the tasks. It stops at the first
// failure: the runner is most likely unavailable, and the next pass retries.
func (s *Server) releaseFinishedSandboxes(tracker *sandboxTracker, idle time.Duration) {
	for _, t := range s.m.List() {
		if s.ctx.Err() != nil {
			return
		}
		if !isTerminalStatus(t.lifecycleSnapshot().Status) || s.engine.IsDeleting(t.ID) || !s.taskQuiescent(t.ID) {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, sandboxReleaseTimeout)
		released, err := tracker.release(ctx, t.ID, idle)
		cancel()
		if err != nil {
			log.Printf("[sandbox] release finished task %s: %v", t.ID, err)
			return
		}
		if released {
			log.Printf("[sandbox] released the sandbox of finished task %s", t.ID)
		}
	}
}
