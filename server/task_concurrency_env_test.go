package server

import "testing"

func TestTaskConcurrencyEnvFallback(t *testing.T) {
	m, _, _ := newSandboxPauseTestTask(t)
	clear := func() {
		t.Helper()
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, settingConcurrencyOn, settingConcurrencyLimit); err != nil {
			t.Fatal(err)
		}
	}
	clear()
	t.Cleanup(clear)
	check := func(env string, on bool, limit int) {
		t.Helper()
		t.Setenv("ARTEX_TASK_CONCURRENCY", env)
		if gotOn, got := m.ConcurrencyLimit(); gotOn != on || got != limit {
			t.Errorf("env %q: ConcurrencyLimit() = %v, %d; want %v, %d", env, gotOn, got, on, limit)
		}
	}
	for _, env := range []string{"", "0", "-1", "two"} {
		check(env, false, 0)
	}
	check("3", true, 3)

	// A saved setting wins, off as well as on.
	if err := m.SetConcurrency(false, 7); err != nil {
		t.Fatal(err)
	}
	check("3", false, 0)
	if err := m.SetConcurrency(true, 7); err != nil {
		t.Fatal(err)
	}
	check("3", true, 7)
	if err := m.pg.SetSetting(settingConcurrencyLimit, ""); err != nil {
		t.Fatal(err)
	}
	check("3", true, 3)
	check("", true, defaultConcurrencyLimit)
}
