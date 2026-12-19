# kernel-lock-forensics 2.0.0

A read-only Linux command-line tool for investigating file lock contention,
uninterruptible tasks and system pressure. It takes snapshots from procfs.
It uses only the Go standard library.

## Build and test

Use Go 1.27 or later. Run these commands in the directory containing main.go.

```bash
go build -o kernel-lock-forensics main.go
go test ./...
go vet ./...
./kernel-lock-forensics -version
```

The tests use temporary directories. They require no root access.
Start the tool as an ordinary user. Process visibility depends on permissions,
the PID namespace, procfs mount options and kernel configuration.

## Start with a snapshot

```bash
./kernel-lock-forensics
./kernel-lock-forensics -verbose -top 10
./kernel-lock-forensics -pid 1234 -threads=true
```

The PID filter applies to task inspection only. The lock table remains visible
so you can find a holder outside the selected process. Pressure and counters
also retain their original scope.

## Compare snapshots

```bash
./kernel-lock-forensics -count 5 -interval 2s
./kernel-lock-forensics -count 3 -interval 1s -format json -output report.json
./kernel-lock-forensics -format csv -output metrics.csv
```

The interval is a pause after each scan. Rates use the actual time between
scan starts. They exclude instantaneous task and page counts, missing values
and decreasing counters. The report stays in memory until sampling ends.
Use bounded counts on large systems. Ctrl+C or SIGTERM during sampling
finishes the current scan and writes the snapshots collected so far.

## Reading the results

Example from a simulated lock group

```text
FILE LOCKS held=1 waiting=1
  waiter=55 group_holder=42 device=08:0a inode=123 POSIX WRITE range=0 EOF
```

PID 55 requested a write lock. PID 42 holds the lock at the head of the
same group. Check both processes and the application's file access pattern.
Group membership alone cannot establish a direct dependency in a nested queue.
A single sample cannot establish a deadlock or how long a request has waited.

- The lock ID is local to the snapshot. Compare device, inode, range and
  process information across samples. OFD locks may have PID -1.
- The lock table covers file locks and leases. Internal kernel mutexes and
  spinlocks are outside its scope.
- State D means uninterruptible sleep. Storage activity can cause it too.
  All observed D-state tasks appear in text even below the warning threshold.
- Wait channels show where tasks sleep. A missing channel or a value of 0
  appears as unknown. Lifetime context switches rank tasks by accumulated
  activity and do not measure lock wait time.
- CPU and I/O alerts use PSI some avg10. A warning appears when the value
  reaches or exceeds its configured percentage.
- Partial visibility means a read or parsing error occurred. Check -verbose.
  A thread can disappear during a scan. Optional absent sysctls are skipped.
  A scan can miss brief locks and cannot see processes hidden by the kernel.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| -proc | /proc | Read another procfs root or a saved fixture |
| -threads | true | Use -threads=false to inspect only thread leaders |
| -pid | 0 | All visible processes, or one positive PID |
| -locks | true | Use -locks=false to skip the file lock table |
| -count | 1 | Number of snapshots |
| -interval | 2s | Minimum 100ms for repeated scans |
| -top | 15 | Text ranking limit for tasks and wait channels |
| -blocked-threshold | 3 | Minimum D-state task count for a warning |
| -cpu-psi-threshold | 20 | CPU percentage from 0 to 100 |
| -io-psi-threshold | 10 | I/O percentage from 0 to 100 |
| -format | text | text, json or csv |
| -output | stdout | Write to a file, replacing its contents |
| -verbose | false | Show raw locks, available kernel settings and errors in text |
| -sys | /sys | Deprecated compatibility option, ignored |
| -version | false | Print the version and exit |

## Automation and changes from 1.0

JSON contains the complete report. The host name and timestamps describe
the machine running the scan, including when -proc points to a fixture.
CSV keeps the seven original columns and adds lock_held, lock_waiting,
finding and error categories. Use JSON for individual tasks and rates.

- JSON lock id replaces address. The device and inode fields are separate.
  Waiting rows include waiting=true and holder_pid when a group holder is known.
- locks.visible counts all parsed records. Use locks.held for holders and
  locks.waiting for queued requests.
- user_stack_kb replaces kernel_stack_kb and reports VmStk from task status.
- Kernel settings are read under the selected proc root in sys/kernel.

Exit 0 means the report was written. Review findings and errors for partial
data. Invalid settings, inaccessible proc root paths caught by validation
and output errors return a nonzero status. New output files are created with
mode 0600 subject to umask. Existing files retain their permissions.
Reports can contain hostnames, process names and file identifiers.

## License

GNU General Public License version 3. See LICENSE.
