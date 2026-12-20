# nextest-measure — interaction spec

The branch contract of the `nextest-measure` wrapper. Nextest starts it in the run phase of the `measure` profile, once per test, as `nextest-measure <test-binary> <args...>`. It runs the test under the memory cap, appends the test's measurements to the receipt, and ends as the test ended. The rules it serves are [test cost](../../docs/agents/standards/testing/tests/test-cost.md); the cap is the `memoryCapMiB` value in [`.agent/orchestrate/settings.json`](../orchestrate/settings.json).

It is a standalone crate with no dependencies; the few OS calls are declared in `src/os_windows.rs` and `src/os_unix.rs`. No role may write this folder ([scope guard](../scope-guard/README.md), `protected`): the owner installs it with `cargo install --path .agent/nextest-measure --locked`, and changes it.

## The receipt

One line per test attempt, appended to `<target>/nextest/<profile>/measure.tsv`, ten tab-separated fields in this order:

1. `run_id`: `NEXTEST_RUN_ID`; a reader takes only the lines of the run it is reading.
2. `test_name`: `NEXTEST_TEST_NAME`, else the test name in the test binary's arguments.
3. `binary_id`: `NEXTEST_BINARY_ID`.
4. `attempt`: `NEXTEST_ATTEMPT`.
5. `elapsed_ms`: wall-clock milliseconds from starting the test to its end.
6. `peak_bytes`: the test's peak memory. On Windows, the highest committed memory of the test and every process it started, taken together. On Linux and macOS, the test process's own peak resident memory.
7. `cap_bytes`: the cap applied, or `0` when none was.
8. `capped`: `yes`, `no`, or `unknown` (see `run`).
9. `exit`: the test's exit code, or `signal <n>` for the signal that ended it.
10. `version`: the wrapper's crate version, so a reader can tell an installed copy older than its source.

A tab or line break inside a field is written as a space, so every record is one line. Each line is appended in one write, so tests running in parallel never interleave within a line.

## settings

### `find_root(start)`

- **A directory at or above `start` holds `.agent/orchestrate/settings.json`.** Outcome: the nearest one.
- **None does.** Outcome: none.

### `memory_cap_mib(text)`

- **`text` holds the key `"memoryCapMiB"`, and the first one's value is a whole number above zero.** Outcome: that number.
- **No such key, or its value is not a whole number (a string, a fraction, an exponent), or is zero.** Outcome: none, and no cap is applied.

## receipt

### `line(record)`

- **Always.** Outcome: the record's ten fields in column order, tab-separated, each tab, carriage return, and line feed inside a field made a space, ending in a line feed.

### `path(root, target_dir, profile)`

- **`target_dir` is set and not empty.** Outcome: `<target_dir>/nextest/<profile>/measure.tsv`, a relative `target_dir` resolved against `root`.
- **Otherwise.** Outcome: `<root>/target/nextest/<profile>/measure.tsv`.

### `append(path, text)`

- **Always.** Dependency calls: create `path`'s folders, open `path` to append, creating it, write `text` in one call. Outcome: the result of those calls.

### `name_from_args(args)`

- **`args` holds `--exact` followed by an argument.** Outcome: that argument.
- **Otherwise, an argument does not begin with `-`.** Outcome: the first such.
- **Otherwise.** Outcome: empty.

## run (Windows)

`run(command, cap)`:

- **Always.** Dependency calls: create a job and a completion port for its messages; with `cap`, limit the job's committed memory to `cap` bytes; start `command` suspended; assign it to the job; resume its thread; wait for it. Every process the test starts is in the job from the test's first instruction. The job does not end its processes when closed, so a process the test leaves running stays visible to nextest's leak detection.
- **Assigning or resuming fails.** Outcome: the test is ended and the error returned.
- **The test ends.** Outcome: its exit status; the job's peak committed memory; `capped` is `yes` when the port holds the job's memory-limit message, else `no`. Windows does not guarantee that message's delivery, so a test that failed with a memory-allocation abort while `capped` reads `no` was most likely capped too.

`exit_like(status)`: ends the wrapper with the test's exit code, or `1` when it has none.

## run (Linux and macOS)

`run(command, cap)`:

- **Always.** Dependency calls: with `cap`, set the test's data-size limit (`RLIMIT_DATA`) to `cap` bytes before it executes; start it; wait for it with `wait4`, retrying on an interrupt. Linux enforces the limit; macOS does not, so there the cap is recorded only.
- **The test ends.** Outcome: its exit status; its own peak resident memory (`ru_maxrss`, in kibibytes on Linux and bytes on macOS, made bytes); `capped` is `unknown` when a cap was set and the test failed, since the system does not say whether the limit caused the failure, else `no`.

`exit_like(status)`: ends the wrapper with the test's exit code; or, for a test a signal ended, restores that signal's default action and raises it, so the wrapper ends by the same signal, falling back to exit code `128 + signal`.

## main

- **No test binary given.** Outcome: a message naming how nextest starts the wrapper; exit code `2`.
- **No settings file at or above the working directory.** Outcome: a message saying there is no cap and no receipt; the test is not run; exit code `3`.
- **The test cannot be started.** Outcome: a message naming the binary and the error; exit code `2`.
- **The test ends and its record is appended.** Outcome: the wrapper ends as the test ended (`exit_like`).
- **The test ends and the record cannot be appended.** Outcome: a message naming the receipt and the error; exit code `3` when the test passed, so a measuring run that cannot record fails instead of passing unmeasured; otherwise the wrapper ends as the test ended.
