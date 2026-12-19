package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "2.0.0"

// Report records and command-line settings.
type Metric struct {
	Name   string  `json:"name"`
	Value  float64 `json:"value"`
	Unit   string  `json:"unit,omitempty"`
	Source string  `json:"source"`
}

type Task struct {
	PID           int    `json:"pid"`
	TID           int    `json:"tid"`
	Name          string `json:"name"`
	State         string `json:"state"`
	Wchan         string `json:"wchan,omitempty"`
	Voluntary     uint64 `json:"voluntary_context_switches"`
	Involuntary   uint64 `json:"involuntary_context_switches"`
	Threads       int    `json:"threads"`
	UserStackKB   uint64 `json:"user_stack_kb,omitempty"`
	BlockedSignal string `json:"blocked_signal_mask,omitempty"`
}

type LockEntry struct {
	ID        string `json:"id"`
	Waiting   bool   `json:"waiting"`
	HolderPID string `json:"holder_pid,omitempty"`
	Policy    string `json:"policy"`
	Type      string `json:"type"`
	Mode      string `json:"mode"`
	PID       string `json:"pid"`
	Device    string `json:"device"`
	Inode     string `json:"inode"`
	Range     string `json:"range"`
	Raw       string `json:"raw"`
}

type Finding struct {
	Severity string `json:"severity"`
	Category string `json:"category"`
	Message  string `json:"message"`
	Evidence string `json:"evidence,omitempty"`
}

type Snapshot struct {
	Time         time.Time      `json:"time"`
	Hostname     string         `json:"hostname"`
	Kernel       string         `json:"kernel"`
	DurationMS   int64          `json:"duration_ms"`
	Metrics      []Metric       `json:"metrics"`
	Tasks        []Task         `json:"tasks,omitempty"`
	Locks        []LockEntry    `json:"locks,omitempty"`
	WaitChannels map[string]int `json:"wait_channels"`
	States       map[string]int `json:"states"`
	Findings     []Finding      `json:"findings"`
	Errors       []string       `json:"errors,omitempty"`
}

type Config struct {
	ShowVersion  bool
	Proc         string
	Sys          string
	Interval     time.Duration
	Count        int
	Format       string
	Output       string
	Top          int
	AllThreads   bool
	IncludeLocks bool
	PID          int
	MinBlocked   int
	CPUThreshold float64
	IOThreshold  float64
	Verbose      bool
}

type Rates struct {
	Elapsed float64            `json:"elapsed_seconds"`
	Values  map[string]float64 `json:"values_per_second"`
}

type Report struct {
	Version   string         `json:"version"`
	Config    map[string]any `json:"config"`
	Snapshots []Snapshot     `json:"snapshots"`
	Rates     []Rates        `json:"rates,omitempty"`
}

// Reading procfs. Missing data should never look like a measured zero.
func read(path string) (string, error) {
	data, err := os.ReadFile(path)
	return strings.TrimSpace(string(data)), err
}

func first(value string) string {
	words := strings.Fields(value)
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

func metric(s *Snapshot, name string, v float64, unit, source string) {
	s.Metrics = append(s.Metrics, Metric{name, v, unit, source})
}

func issue(s *Snapshot, category string, e error) {
	if e != nil {
		s.Errors = append(s.Errors, category+": "+e.Error())
	}
}

func find(s *Snapshot, severity, category, message, evidence string) {
	s.Findings = append(s.Findings, Finding{severity, category, message, evidence})
}

func metricValue(s Snapshot, name string) (float64, bool) {
	for _, m := range s.Metrics {
		if m.Name == name {
			return m.Value, true
		}
	}
	return 0, false
}

// Keep integer counts separate from instantaneous values such as queue depth.
func readCounts(s *Snapshot, path, prefix string, units map[string]string) {
	data, err := read(path)
	if err != nil {
		issue(s, prefix, err)
		return
	}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := fields[0]
		unit, ok := units[key]
		if !ok {
			continue
		}
		if len(fields) < 2 {
			issue(s, prefix, fmt.Errorf("missing value for %s", key))
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			issue(s, prefix+"."+key, err)
			continue
		}
		metric(s, prefix+"."+key, float64(value), unit, path)
	}
}

func pressure(s *Snapshot, path, prefix string) {
	data, err := read(path)
	if err != nil {
		issue(s, prefix, err)
		return
	}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || (fields[0] != "some" && fields[0] != "full") {
			issue(s, prefix, errors.New("invalid pressure record"))
			continue
		}
		for _, pair := range fields[1:] {
			key, raw, ok := strings.Cut(pair, "=")
			if !ok {
				issue(s, prefix, fmt.Errorf("invalid field %q", pair))
				continue
			}
			name := prefix + "." + fields[0] + "." + key
			switch key {
			case "total":
				total, err := strconv.ParseUint(raw, 10, 64)
				if err != nil {
					issue(s, name, err)
					continue
				}
				metric(s, name, float64(total), "microseconds", path)
			case "avg10", "avg60", "avg300":
				value, err := strconv.ParseFloat(raw, 64)
				if err != nil || !validPercent(value) {
					issue(s, name, fmt.Errorf("invalid percentage %q", raw))
					continue
				}
				metric(s, name, value, "percent", path)
			}
		}
	}
}

func interrupts(s *Snapshot, path string) {
	data, err := read(path)
	if err != nil {
		issue(s, "softirq", err)
		return
	}
	lines := strings.Split(data, "\n")
rows:
	for _, line := range lines {
		label, counts, ok := strings.Cut(line, ":")
		if !ok {
			continue
		} // CPU header
		name := "softirq." + strings.TrimSpace(label)
		var sum uint64
		for _, field := range strings.Fields(counts) {
			value, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				issue(s, name, err)
				continue rows
			}
			sum += value
		}
		if strings.TrimSpace(counts) != "" {
			metric(s, name, float64(sum), "counter", path)
		}
	}
}

var kernelSettings = []string{
	"sched_schedstats", "hung_task_timeout_secs", "watchdog", "softlockup_panic",
	"hung_task_panic", "pid_max", "threads-max",
}

func sysKernel(s *Snapshot, proc string) {
	for _, key := range kernelSettings {
		path := filepath.Join(proc, "sys", "kernel", key)
		data, err := read(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} // Optional kernel feature.
		if err != nil {
			issue(s, key, err)
			continue
		}
		value, err := strconv.ParseInt(data, 10, 64)
		if err != nil {
			issue(s, path, err)
			continue
		}
		metric(s, "kernel."+key, float64(value), "setting", path)
	}
}

// Task collection. A thread can exit between the directory scan and status read.
func collectTask(s *Snapshot, proc string, pid, tid int) {
	base := filepath.Join(proc, strconv.Itoa(pid), "task", strconv.Itoa(tid))
	path := filepath.Join(base, "status")
	data, err := read(path)
	if err != nil {
		issue(s, "task", err)
		return
	}
	fields := make(map[string]string)
	for _, line := range strings.Split(data, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok {
			fields[key] = strings.TrimSpace(value)
		}
	}
	if first(fields["State"]) == "" {
		issue(s, path, errors.New("missing task state"))
		return
	}
	count := func(key string) uint64 {
		raw, ok := fields[key]
		if !ok {
			return 0
		}
		value, err := strconv.ParseUint(first(raw), 10, 64)
		if err != nil {
			issue(s, path+" "+key, err)
			return 0
		}
		return value
	}
	task := Task{
		PID: pid, TID: tid,
		Name: fields["Name"], State: first(fields["State"]),
		Voluntary:     count("voluntary_ctxt_switches"),
		Involuntary:   count("nonvoluntary_ctxt_switches"),
		Threads:       int(count("Threads")),
		UserStackKB:   count("VmStk"),
		BlockedSignal: fields["SigBlk"],
	}
	task.Wchan, err = read(filepath.Join(base, "wchan"))
	if err != nil {
		issue(s, "wchan", err)
	}
	if task.Wchan == "" || task.Wchan == "0" {
		task.Wchan = "unknown"
	}
	s.Tasks = append(s.Tasks, task)
	s.States[task.State]++
	s.WaitChannels[task.Wchan]++
}

func collectTasks(s *Snapshot, c Config) {
	var pids []int
	if c.PID > 0 {
		pids = []int{c.PID}
	} else {
		dirs, err := os.ReadDir(c.Proc)
		if err != nil {
			issue(s, "tasks", err)
			return
		}
		for _, dir := range dirs {
			pid, err := strconv.Atoi(dir.Name())
			if err == nil && pid > 0 {
				pids = append(pids, pid)
			}
		}
	}
	for _, pid := range pids {
		if !c.AllThreads {
			collectTask(s, c.Proc, pid, pid)
			continue
		}
		dir := filepath.Join(c.Proc, strconv.Itoa(pid), "task")
		threads, err := os.ReadDir(dir)
		if err != nil {
			issue(s, "threads", err)
			continue
		}
		for _, thread := range threads {
			tid, err := strconv.Atoi(thread.Name())
			if err == nil && tid > 0 {
				collectTask(s, c.Proc, pid, tid)
			}
		}
	}
	metric(s, "tasks.observed", float64(len(s.Tasks)), "tasks", c.Proc)
	metric(s, "tasks.uninterruptible", float64(s.States["D"]), "tasks", c.Proc)
	metric(s, "tasks.running", float64(s.States["R"]), "tasks", c.Proc)
	metric(s, "tasks.sleeping", float64(s.States["S"]), "tasks", c.Proc)
}

// File locks. The ID is an ordinal local to one snapshot.
// An arrow identifies a waiting request in the same lock group.
func parseLock(line string) (LockEntry, error) {
	fields := strings.Fields(line)
	if len(fields) < 8 || !strings.HasSuffix(fields[0], ":") {
		return LockEntry{}, errors.New("invalid lock record")
	}
	id := strings.TrimSuffix(fields[0], ":")
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return LockEntry{}, err
	}
	fields = fields[1:]
	waiting := fields[0] == "->"
	for len(fields) > 0 && fields[0] == "->" {
		fields = fields[1:]
	}
	if len(fields) != 7 {
		return LockEntry{}, errors.New("unexpected number of lock fields")
	}
	if _, err := strconv.ParseInt(fields[3], 10, 64); err != nil {
		return LockEntry{}, err
	}
	parts := strings.Split(fields[4], ":")
	if len(parts) != 3 {
		return LockEntry{}, fmt.Errorf("invalid device and inode %q", fields[4])
	}
	for _, component := range parts[:2] {
		if _, err := strconv.ParseUint(component, 16, 64); err != nil {
			return LockEntry{}, err
		}
	}
	if _, err := strconv.ParseUint(parts[2], 10, 64); err != nil {
		return LockEntry{}, err
	}
	return LockEntry{
		ID: id, Waiting: waiting,
		Type: fields[0], Policy: fields[1], Mode: fields[2],
		PID: fields[3], Device: parts[0] + ":" + parts[1], Inode: parts[2],
		Range: fields[5] + " " + fields[6], Raw: line,
	}, nil
}

func collectLocks(s *Snapshot, c Config) {
	path := filepath.Join(c.Proc, "locks")
	file, err := os.Open(path)
	if err != nil {
		issue(s, "locks", err)
		return
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	holders := make(map[string]string)
	waiting := 0
	line := 0
	for scanner.Scan() {
		line++
		lock, err := parseLock(scanner.Text())
		if err != nil {
			issue(s, fmt.Sprintf("%s line %d", path, line), err)
			continue
		}
		group := lock.ID + ":" + lock.Device + ":" + lock.Inode
		if lock.Waiting {
			waiting++
			lock.HolderPID = holders[group]
		} else {
			holders[group] = lock.PID
		}
		s.Locks = append(s.Locks, lock)
	}
	issue(s, "locks.scan", scanner.Err())
	metric(s, "locks.visible", float64(len(s.Locks)), "locks", path)
	metric(s, "locks.held", float64(len(s.Locks)-waiting), "locks", path)
	metric(s, "locks.waiting", float64(waiting), "requests", path)
	if waiting > 0 {
		find(s, "warning", "file_lock_contention", fmt.Sprintf("%d waiting file lock requests", waiting), path)
	}
}

// Assemble one snapshot, then evaluate warning thresholds.
func collect(c Config) Snapshot {
	start := time.Now()
	s := Snapshot{
		Time: start, Metrics: []Metric{}, Findings: []Finding{},
		WaitChannels: map[string]int{}, States: map[string]int{},
	}
	var err error
	s.Hostname, err = os.Hostname()
	issue(&s, "hostname", err)
	s.Kernel, err = read(filepath.Join(c.Proc, "sys", "kernel", "osrelease"))
	issue(&s, "kernel release", err)
	for _, resource := range []string{"cpu", "io", "memory"} {
		pressure(&s, filepath.Join(c.Proc, "pressure", resource), "psi."+resource)
	}
	readCounts(&s, filepath.Join(c.Proc, "stat"), "proc.stat", map[string]string{
		"ctxt": "counter", "processes": "counter", "intr": "counter", "softirq": "counter",
		"procs_running": "tasks", "procs_blocked": "tasks",
	})
	readCounts(&s, filepath.Join(c.Proc, "vmstat"), "vmstat", map[string]string{
		"nr_dirty": "pages", "nr_writeback": "pages",
		"pgfault": "counter", "pgmajfault": "counter", "pswpin": "counter", "pswpout": "counter",
		"allocstall_normal": "counter", "pgscan_kswapd": "counter", "pgscan_direct": "counter",
	})
	interrupts(&s, filepath.Join(c.Proc, "softirqs"))
	collectTasks(&s, c)
	if c.IncludeLocks {
		collectLocks(&s, c)
	}
	sysKernel(&s, c.Proc)

	for _, check := range []struct {
		resource  string
		threshold float64
	}{
		{"cpu", c.CPUThreshold}, {"io", c.IOThreshold},
	} {
		name := "psi." + check.resource + ".some.avg10"
		if value, ok := metricValue(s, name); ok && value >= check.threshold {
			message := fmt.Sprintf("%s %.2f%% reached threshold %.2f%%", name, value, check.threshold)
			find(&s, "warning", check.resource+"_pressure", message, filepath.Join(c.Proc, "pressure", check.resource))
		}
	}
	if s.States["D"] >= c.MinBlocked {
		message := fmt.Sprintf("%d tasks in uninterruptible sleep", s.States["D"])
		find(&s, "warning", "blocked_tasks", message, filepath.Join(c.Proc, "PID/task/TID/status"))
	}
	if len(s.Errors) > 0 {
		find(&s, "info", "partial_visibility", fmt.Sprintf("%d collection errors", len(s.Errors)), "use -verbose for details")
	}
	s.DurationMS = time.Since(start).Milliseconds()
	return s
}

func rates(a, b Snapshot) Rates {
	elapsed := b.Time.Sub(a.Time).Seconds()
	r := Rates{Elapsed: elapsed, Values: map[string]float64{}}
	if elapsed <= 0 {
		return r
	}
	for _, m := range b.Metrics {
		if m.Unit != "counter" {
			continue
		}
		old, ok := metricValue(a, m.Name)
		if ok && m.Value >= old {
			r.Values[m.Name] = (m.Value - old) / elapsed
		}
	}
	return r
}

func taskRank(tasks []Task, top int) []Task {
	copyTasks := append([]Task{}, tasks...)
	sort.Slice(copyTasks, func(i, j int) bool {
		a := copyTasks[i].Voluntary + copyTasks[i].Involuntary
		b := copyTasks[j].Voluntary + copyTasks[j].Involuntary
		if a == b && copyTasks[i].PID == copyTasks[j].PID {
			return copyTasks[i].TID < copyTasks[j].TID
		}
		if a == b {
			return copyTasks[i].PID < copyTasks[j].PID
		}
		return a > b
	})
	if top > 0 && len(copyTasks) > top {
		copyTasks = copyTasks[:top]
	}
	return copyTasks
}

func channelRank(m map[string]int, top int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] == m[keys[j]] {
			return keys[i] < keys[j]
		}
		return m[keys[i]] > m[keys[j]]
	})
	if top > 0 && len(keys) > top {
		keys = keys[:top]
	}
	return keys
}

func writeLocks(w io.Writer, s Snapshot, verbose bool) {
	held, ok := metricValue(s, "locks.held")
	waiting, _ := metricValue(s, "locks.waiting")
	if ok {
		fmt.Fprintf(w, "FILE LOCKS held=%.0f waiting=%.0f\n", held, waiting)
	} else {
		fmt.Fprintln(w, "FILE LOCKS unavailable")
	}
	for _, lock := range s.Locks {
		if lock.Waiting {
			holder := lock.HolderPID
			if holder == "" || holder == "-1" {
				holder = "unknown"
			}
			fmt.Fprintf(w, "  waiter=%s group_holder=%s device=%s inode=%s %s %s range=%s\n",
				lock.PID, holder, lock.Device, lock.Inode, lock.Type, lock.Mode, lock.Range)
		}
		if verbose {
			fmt.Fprintln(w, "  "+lock.Raw)
		}
	}
}

// Text reports show waiting requests even when their tasks rank below -top.
func writeText(out io.Writer, r Report, c Config) error {
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "kernel-lock-forensics v%s\n", r.Version)
	for i, s := range r.Snapshots {
		fmt.Fprintf(w, "\nSNAPSHOT %d  %s  host=%s kernel=%s scan=%dms\n",
			i+1, s.Time.Format(time.RFC3339), s.Hostname, s.Kernel, s.DurationMS)
		fmt.Fprintf(w, "TASKS observed=%d running=%d sleeping=%d uninterruptible=%d\n",
			len(s.Tasks), s.States["R"], s.States["S"], s.States["D"])
		summary := []string{
			"psi.cpu.some.avg10", "psi.cpu.full.avg10",
			"psi.io.some.avg10", "psi.memory.some.avg10",
			"proc.stat.procs_running", "proc.stat.procs_blocked",
		}
		for _, name := range summary {
			if v, ok := metricValue(s, name); ok {
				fmt.Fprintf(w, "  %-34s %12.2f\n", name, v)
			}
		}
		fmt.Fprintln(w, "WAIT CHANNELS")
		for _, name := range channelRank(s.WaitChannels, c.Top) {
			fmt.Fprintf(w, "  %-42s %d\n", name, s.WaitChannels[name])
		}
		fmt.Fprintln(w, "TOP TASKS BY LIFETIME CONTEXT SWITCHES")
		fmt.Fprintln(w, "  PID      TID      STATE   VOLUNTARY    INVOLUNTARY   WCHAN                 NAME")
		for _, t := range taskRank(s.Tasks, c.Top) {
			fmt.Fprintf(w, "  %-8d %-8d %-7s %-12d %-13d %-21.21s %s\n",
				t.PID, t.TID, t.State, t.Voluntary, t.Involuntary, t.Wchan, strconv.Quote(t.Name))
		}

		if s.States["D"] > 0 {
			fmt.Fprintln(w, "UNINTERRUPTIBLE TASKS")
			for _, task := range s.Tasks {
				if task.State == "D" {
					fmt.Fprintf(w, "  pid=%d tid=%d wchan=%s name=%q\n", task.PID, task.TID, task.Wchan, task.Name)
				}
			}
		}
		if c.IncludeLocks {
			writeLocks(w, s, c.Verbose)
		}
		if c.Verbose {
			for _, m := range s.Metrics {
				if m.Unit == "setting" {
					fmt.Fprintf(w, "  %-34s %.0f\n", m.Name, m.Value)
				}
			}
		}
		for _, f := range s.Findings {
			fmt.Fprintf(w, "FINDING [%s] %s: %s\n", strings.ToUpper(f.Severity), f.Category, f.Message)
		}
		if c.Verbose {
			for _, e := range s.Errors {
				fmt.Fprintf(w, "READ ERROR %s\n", e)
			}
		}
		if i > 0 && i-1 < len(r.Rates) {
			fmt.Fprintf(w, "RATES (%.2fs)\n", r.Rates[i-1].Elapsed)
			keys := make([]string, 0, len(r.Rates[i-1].Values))
			for k := range r.Rates[i-1].Values {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(w, "  %-34s %12.2f/s\n", k, r.Rates[i-1].Values[k])
			}
		}
	}

	return w.Flush()
}

// Preserve the seven CSV columns. Category selects the meaning of each row.
func writeCSV(w io.Writer, r Report) error {
	writer := csv.NewWriter(w)
	if err := writer.Write([]string{"timestamp", "host", "category", "name", "value", "unit", "source"}); err != nil {
		return err
	}
	for _, s := range r.Snapshots {
		timestamp := s.Time.Format(time.RFC3339Nano)
		var writeErr error
		row := func(category, name, value, unit, source string) {
			if writeErr == nil {
				writeErr = writer.Write([]string{timestamp, s.Hostname, category, name, value, unit, source})
			}
		}
		for _, m := range s.Metrics {
			row("metric", m.Name, strconv.FormatFloat(m.Value, 'f', -1, 64), m.Unit, m.Source)
		}
		for _, name := range channelRank(s.WaitChannels, 0) {
			row("wchan", name, strconv.Itoa(s.WaitChannels[name]), "tasks", fmt.Sprint(r.Config["proc"]))
		}
		for _, lock := range s.Locks {
			category := "lock_held"
			if lock.Waiting {
				category = "lock_waiting"
			}
			row(category, lock.Device+":"+lock.Inode, lock.PID, "pid", lock.Raw)
		}
		for _, f := range s.Findings {
			row("finding", f.Category, f.Message, f.Severity, f.Evidence)
		}
		for _, message := range s.Errors {
			row("error", "collection", message, "", "")
		}
		if writeErr != nil {
			return writeErr
		}
	}
	writer.Flush()
	return writer.Error()
}

func writeReport(w io.Writer, r Report, c Config) error {
	switch c.Format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "csv":
		return writeCSV(w, r)
	default:
		return writeText(w, r, c)
	}
}

// Command-line validation and sampling.
func validPercent(value float64) bool {
	return value >= 0 && value <= 100
}

func validate(c Config) error {
	if c.PID < 0 {
		return errors.New("pid must be >= 0")
	}
	if c.MinBlocked < 1 {
		return errors.New("blocked-threshold must be >= 1")
	}
	if !validPercent(c.CPUThreshold) || !validPercent(c.IOThreshold) {
		return errors.New("PSI thresholds must be between 0 and 100")
	}
	if c.Interval < 0 {
		return errors.New("interval cannot be negative")
	}
	if c.Count < 1 {
		return errors.New("count must be >= 1")
	}
	if c.Interval < 100*time.Millisecond && c.Count > 1 {
		return errors.New("interval must be >= 100ms")
	}
	if c.Top < 1 {
		return errors.New("top must be >= 1")
	}
	if c.Format != "text" && c.Format != "json" && c.Format != "csv" {
		return errors.New("format must be text, json, or csv")
	}

	info, err := os.Stat(c.Proc)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("proc root must be a directory")
	}
	return nil
}

func run(c Config) error {
	if err := validate(c); err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	report := Report{
		Version: version,
		Config: map[string]any{
			"proc": c.Proc, "interval": c.Interval.String(), "count": c.Count,
			"all_threads": c.AllThreads, "include_locks": c.IncludeLocks,
			"pid": c.PID, "blocked_threshold": c.MinBlocked,
			"cpu_psi_threshold": c.CPUThreshold, "io_psi_threshold": c.IOThreshold,
		},
	}
sampling:
	for i := 0; i < c.Count; i++ {
		if i > 0 {
			select {
			case <-signals:
				break sampling
			case <-time.After(c.Interval):
			}
		}
		snapshot := collect(c)
		if i > 0 {
			report.Rates = append(report.Rates, rates(report.Snapshots[i-1], snapshot))
		}
		report.Snapshots = append(report.Snapshots, snapshot)
	}
	if c.Output == "" {
		return writeReport(os.Stdout, report, c)
	}
	file, err := os.OpenFile(c.Output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	writeErr := writeReport(file, report, c)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func main() {
	var c Config
	flag.BoolVar(&c.ShowVersion, "version", false, "print version and exit")
	flag.StringVar(&c.Proc, "proc", "/proc", "procfs root")
	flag.StringVar(&c.Sys, "sys", "/sys", "deprecated compatibility option, ignored")
	flag.DurationVar(&c.Interval, "interval", 2*time.Second, "sampling interval")
	flag.IntVar(&c.Count, "count", 1, "number of snapshots")
	flag.StringVar(&c.Format, "format", "text", "text, json or csv")
	flag.StringVar(&c.Output, "output", "", "output file, default stdout")
	flag.IntVar(&c.Top, "top", 15, "top tasks and wait channels")
	flag.BoolVar(&c.AllThreads, "threads", true, "inspect individual threads")
	flag.BoolVar(&c.IncludeLocks, "locks", true, "inspect /proc/locks")
	flag.IntVar(&c.PID, "pid", 0, "restrict task inspection to process ID")
	flag.IntVar(&c.MinBlocked, "blocked-threshold", 3, "uninterruptible tasks warning threshold")
	flag.Float64Var(&c.CPUThreshold, "cpu-psi-threshold", 20, "CPU PSI some avg10 warning percent")
	flag.Float64Var(&c.IOThreshold, "io-psi-threshold", 10, "IO PSI some avg10 warning percent")
	flag.BoolVar(&c.Verbose, "verbose", false, "include read errors and raw lock records")
	flag.Parse()

	if c.ShowVersion {
		fmt.Println("kernel-lock-forensics", version)
		return
	}
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
		os.Exit(2)
	}
	if err := run(c); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
