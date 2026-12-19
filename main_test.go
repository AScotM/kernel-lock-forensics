package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// All tests use a private procfs fixture. No privileges or live workloads required.
func put(t *testing.T, root, path, data string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"sys/kernel/osrelease": "test-kernel",
		"sys/kernel/pid_max":   "4194304",
		"stat":                 "ctxt 100\nprocs_running 3\nprocs_blocked 2\n",
		"vmstat":               "nr_dirty 30\nnr_writeback 5\npgfault 20",
		"softirqs":             " CPU0 CPU1\n TIMER: 1 4",
		"pressure/cpu":         "some avg10=20.00 avg60=2.0 total=88",
		"pressure/io":          "some avg10=0.01 total=120",
		"pressure/memory":      "some avg10=0.1 total=70",
		"42/task/42/status":    "Name: worker: one\nState: S (sleeping)\nVmStk: 132 kB\nvoluntary_ctxt_switches: 400",
		"42/task/42/wchan":     "0",
		"42/task/43/status":    "Name: worker two\nState: D (disk sleep)\nThreads: 2",
		"42/task/43/wchan":     "io_schedule",
		"locks":                "1: POSIX ADVISORY WRITE 42 08:0a:123 0 EOF\n1: -> POSIX ADVISORY WRITE 55 08:0a:123 0 EOF\n",
	}
	for path, data := range files {
		put(t, root, path, data)
	}
	return Config{Proc: root, AllThreads: true, IncludeLocks: true, Top: 1, MinBlocked: 1,
		Count: 1, Format: "text", CPUThreshold: 20, IOThreshold: 10}
}

func expectMetric(t *testing.T, s Snapshot, name string, want float64) {
	t.Helper()
	if got, ok := metricValue(s, name); !ok || got != want {
		t.Errorf("%s = %v (present %v), want %v", name, got, ok, want)
	}
}

func TestSnapshot(t *testing.T) {
	c := fixture(t)
	s := collect(c)
	if len(s.Errors) > 0 {
		t.Fatal(s.Errors)
	}
	expectMetric(t, s, "kernel.pid_max", 4194304)
	expectMetric(t, s, "softirq.TIMER", 5)
	expectMetric(t, s, "tasks.uninterruptible", 1)
	if len(s.Tasks) != 2 || s.Tasks[0].UserStackKB != 132 || s.Tasks[0].Name != "worker: one" || s.WaitChannels["unknown"] != 1 {
		t.Fatal(s.Tasks)
	}
	categories := map[string]bool{}
	for _, f := range s.Findings {
		categories[f.Category] = true
	}
	if !categories["file_lock_contention"] || !categories["blocked_tasks"] || !categories["cpu_pressure"] || categories["io_pressure"] {
		t.Fatal(s.Findings)
	}
}

func TestLockGroups(t *testing.T) {
	c := fixture(t)
	s := collect(c)
	expectMetric(t, s, "locks.held", 1)
	expectMetric(t, s, "locks.waiting", 1)
	if len(s.Locks) != 2 {
		t.Fatal(s.Locks)
	}
	waiter := s.Locks[1]
	if !waiter.Waiting || waiter.HolderPID != "42" || waiter.PID != "55" || waiter.Device != "08:0a" || waiter.Inode != "123" {
		t.Fatal(waiter)
	}
	put(t, c.Proc, "locks", "1: -> FLOCK ADVISORY WRITE 70 08:0a:123 0 EOF")
	if next := collect(c); len(next.Locks) != 1 || next.Locks[0].HolderPID != "" {
		t.Fatal(next.Locks)
	}
}

func TestLockVariants(t *testing.T) {
	lock, err := parseLock("7: OFDLCK ADVISORY WRITE -1 00:2f:300 2 32")
	if err != nil || lock.PID != "-1" || lock.Range != "2 32" || lock.Waiting {
		t.Fatal(lock, err)
	}
	for _, line := range []string{"", "1: ->", "1: FLOCK ADVISORY WRITE 1 bad 0 EOF", "1: POSIX ADVISORY READ xyz 00:01:2 0 EOF"} {
		if _, err := parseLock(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestFilters(t *testing.T) {
	c := fixture(t)
	c.AllThreads = false
	c.PID = 42
	c.IncludeLocks = false
	s := collect(c)
	if len(s.Tasks) != 1 || s.Tasks[0].TID != 42 || len(s.Locks) != 0 {
		t.Fatal(s)
	}
	c.PID = 999
	if s = collect(c); len(s.Errors) == 0 || len(s.Tasks) > 0 {
		t.Fatal("missing process went unnoticed")
	}
}

func TestRates(t *testing.T) {
	c := fixture(t)
	before := collect(c)
	put(t, c.Proc, "stat", "ctxt 120\nprocs_running 8\nprocs_blocked 7")
	put(t, c.Proc, "vmstat", "nr_dirty 37\nnr_writeback 9\npgfault 3")
	after := collect(c)
	after.Time = before.Time.Add(2 * time.Second)
	r := rates(before, after)
	if r.Values["proc.stat.ctxt"] != 10 {
		t.Fatal(r)
	}
	for _, key := range []string{"proc.stat.procs_running", "proc.stat.procs_blocked", "vmstat.nr_dirty", "vmstat.nr_writeback", "vmstat.pgfault", "psi.cpu.some.avg10"} {
		if _, ok := r.Values[key]; ok {
			t.Errorf("unexpected rate %s", key)
		}
	}
	if len(rates(before, before).Values) != 0 {
		t.Error("zero duration")
	}
}

func TestPartialVisibility(t *testing.T) {
	c := fixture(t)
	for _, path := range []string{"locks", "42/task/42/wchan", "42/task/43/status"} {
		if err := os.Remove(filepath.Join(c.Proc, path)); err != nil {
			t.Fatal(err)
		}
	}
	put(t, c.Proc, "pressure/io", "some avg10=NaN")
	s := collect(c)
	if len(s.Errors) != 4 {
		t.Fatal(s.Errors)
	}
	for _, name := range []string{"locks.visible", "psi.io.some.avg10"} {
		if _, ok := metricValue(s, name); ok {
			t.Fatal(name)
		}
	}
	var buf bytes.Buffer
	if err := writeText(&buf, Report{Snapshots: []Snapshot{s}}, c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "FILE LOCKS unavailable") || !strings.Contains(buf.String(), "partial_visibility") {
		t.Fatal(buf.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestReports(t *testing.T) {
	c := fixture(t)
	r := Report{Version: version, Snapshots: []Snapshot{collect(c)}, Config: map[string]any{"proc": c.Proc}}
	for _, format := range []string{"text", "json", "csv"} {
		c.Format = format
		if err := writeReport(failingWriter{}, r, c); err == nil {
			t.Errorf("%s ignored failure", format)
		}
		var buf bytes.Buffer
		if err := writeReport(&buf, r, c); err != nil {
			t.Fatal(err)
		}
		switch format {
		case "text":
			for _, word := range []string{"tid=43", "waiter=55 group_holder=42", "UNINTERRUPTIBLE TASKS"} {
				if !strings.Contains(buf.String(), word) {
					t.Error(word)
				}
			}
		case "json":
			if !json.Valid(buf.Bytes()) || strings.Contains(buf.String(), "kernel_stack_kb") || !strings.Contains(buf.String(), "user_stack_kb") {
				t.Fatal(buf.String())
			}
		case "csv":
			rows, err := csv.NewReader(&buf).ReadAll()
			if err != nil || len(rows) < 2 || len(rows[0]) != 7 {
				t.Fatal(err, rows)
			}
		}
	}
}

func TestValidation(t *testing.T) {
	c := fixture(t)
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(x *Config) { x.Count = 0 }, func(x *Config) { x.Top = 0 },
		func(x *Config) { x.PID = -1 }, func(x *Config) { x.Count = 2; x.Interval = time.Millisecond },
		func(x *Config) { x.CPUThreshold = math.NaN() }, func(x *Config) { x.IOThreshold = 101 },
		func(x *Config) { x.MinBlocked = 0 }, func(x *Config) { x.Format = "xml" },
		func(x *Config) { x.Proc = filepath.Join(c.Proc, "missing") },
	} {
		invalid := c
		change(&invalid)
		if validate(invalid) == nil {
			t.Errorf("accepted %+v", invalid)
		}
	}
}
