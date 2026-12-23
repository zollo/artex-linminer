package server

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

func execTask(t *testing.T, c *sandboxTracker, id string) {
	t.Helper()
	if _, err := c.Exec(t.Context(), id, sandbox.ExecRequest{}); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxTrackerRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := &stubSandboxClient{}
		tr := newSandboxTracker(stub)
		release := func(want bool) {
			t.Helper()
			got, err := tr.release(t.Context(), "1", time.Minute)
			if err != nil || got != want {
				t.Fatalf("release = %v, %v; want %v", got, err, want)
			}
		}
		release(false) // never used
		execTask(t, tr, "1")
		release(false) // used a moment ago
		time.Sleep(time.Minute)
		release(true)
		release(false) // already gone
		execTask(t, tr, "1")
		time.Sleep(time.Minute)
		release(true) // a follow-up command made a new sandbox
		if len(stub.deletes) != 2 {
			t.Fatalf("deletes = %v, want 2", stub.deletes)
		}

		execTask(t, tr, "1")
		if _, err := tr.Delete(t.Context(), "1"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		release(false) // deleted with the task
	})
}

func TestSandboxTrackerReleaseSkipsRunningCommand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		finish := make(chan struct{})
		stub := &stubSandboxClient{execFn: func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			<-finish
			return sandbox.ExecResponse{}, nil
		}}
		tr := newSandboxTracker(stub)
		go func() { _, _ = tr.Exec(t.Context(), "1", sandbox.ExecRequest{}) }()
		synctest.Wait()
		time.Sleep(time.Hour)
		if got, err := tr.release(t.Context(), "1", time.Minute); got || err != nil || len(stub.deletes) != 0 {
			t.Fatalf("released under a running command: %v, %v, %v", got, err, stub.deletes)
		}
		close(finish)
		synctest.Wait()
	})
}

func TestSandboxTrackerCommandWaitsForRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		finish := make(chan struct{})
		stub := &archiveSandboxClient{deleteFn: func(context.Context, string) error {
			<-finish
			return nil
		}}
		tr := newSandboxTracker(stub)
		tr.adopt("1")
		go func() { _, _ = tr.release(t.Context(), "1", 0) }()
		synctest.Wait()

		// A cancelled command does not wait for the release.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := tr.Exec(ctx, "1", sandbox.ExecRequest{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("cancelled command = %v", err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := tr.Exec(t.Context(), "1", sandbox.ExecRequest{})
			done <- err
		}()
		synctest.Wait()
		if len(stub.execs) != 0 {
			t.Fatal("command reached the runner during the release")
		}
		close(finish)
		if err := <-done; err != nil || len(stub.execs) != 1 {
			t.Fatalf("command after the release: %v, %d execs", err, len(stub.execs))
		}
	})
}

func TestSandboxTrackerRetriesFailedRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fail := errors.New("runner error")
		stub := &archiveSandboxClient{deleteFn: func(context.Context, string) error { return fail }}
		tr := newSandboxTracker(stub)
		tr.adopt("1")
		time.Sleep(time.Minute)
		if got, err := tr.release(t.Context(), "1", time.Minute); got || !errors.Is(err, fail) {
			t.Fatalf("release = %v, %v", got, err)
		}
		if got, err := tr.release(t.Context(), "1", time.Minute); got || err != nil {
			t.Fatalf("retried without a pause: %v, %v", got, err)
		}
		time.Sleep(time.Minute)
		fail = nil
		if got, err := tr.release(t.Context(), "1", time.Minute); !got || err != nil {
			t.Fatalf("retry = %v, %v", got, err)
		}
	})
}

func TestReleaseFinishedSandboxes(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	s.ctx = t.Context()
	stub := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Workers: 1}}
	tr := newSandboxTracker(stub)
	pass := func(why string, want bool) {
		t.Helper()
		stub.deletes = nil
		s.releaseFinishedSandboxes(tr, 0)
		if got := slices.Contains(stub.deletes, task.ID); got != want {
			t.Fatalf("%s: released = %v, want %v", why, got, want)
		}
	}

	stub.healthEr = sandbox.ErrRunnerUnavailable
	if s.adoptSandboxes(tr) {
		t.Fatal("adopted without a runner")
	}
	stub.healthEr = nil
	if !s.adoptSandboxes(tr) {
		t.Fatal("not adopted")
	}
	pass("running task", false)
	if err := m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	pass("paused task", false)
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	s.chatBusy[task.ID] = true
	pass("finished task with a chat turn", false)
	delete(s.chatBusy, task.ID)
	if !s.engine.beginTaskOperation(task.ID) {
		t.Fatal("begin task operation")
	}
	pass("finished task with a worker still settling", false)
	s.engine.decInflight(task.ID)
	pass("finished task", true)
	pass("finished task again", false)
	execTask(t, tr, task.ID)
	pass("follow-up command on a finished task", true)
}

// The engine, the agent tools and the server must share one tracker, or a
// release could miss a command.
func TestServerSharesSandboxTracker(t *testing.T) {
	m, _, _ := newSandboxPauseTestTask(t)
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	ctx, cancel := context.WithCancel(t.Context())
	s := New(ctx, m, t.TempDir(), m.dir, t.TempDir(), WithSandbox(&stubSandboxClient{}, sandbox.ModeRequired))
	t.Cleanup(func() {
		cancel()
		if err := s.Wait(context.Background()); err != nil {
			t.Error(err)
		}
	})
	tr, ok := s.sandboxClient.(*sandboxTracker)
	if !ok || s.engine.sandboxClient != SandboxClient(tr) || agent.CurrentSandboxExecutor().Runner != agent.SandboxRunner(tr) {
		t.Fatalf("server %T, engine %T, agent %T do not share a tracker", s.sandboxClient, s.engine.sandboxClient, agent.CurrentSandboxExecutor().Runner)
	}
}

func TestSandboxTrackerKeepsMCP(t *testing.T) {
	var c SandboxClient = newSandboxTracker(&stubSandboxClient{})
	r, ok := c.(sandbox.MCPRunner)
	if !ok {
		t.Fatal("the tracker hides the runner's MCP support")
	}
	if _, err := r.MCP(t.Context(), "1", sandbox.MCPRequest{}); err == nil {
		t.Fatal("MCP succeeded without runner support")
	}
}
