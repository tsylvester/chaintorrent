//! Linux and macOS: runs the test with a data-size limit and reads its peak resident memory when it ends.
//! Linux enforces the limit; macOS does not, so there the cap is recorded and the memory measured only.
//! Contract: ../interaction.spec.md, "run (Linux and macOS)".

#[cfg(not(target_pointer_width = "64"))]
compile_error!("nextest-measure declares the 64-bit layouts of rusage and rlimit only");

use std::io;
use std::os::raw::{c_int, c_long};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus};

use crate::receipt::Capped;
use crate::Outcome;

const RLIMIT_DATA: c_int = 2;
const SIG_DFL: usize = 0;
const EINTR: i32 = 4;

#[repr(C)]
struct Rlimit {
    current: u64,
    maximum: u64,
}

#[repr(C)]
struct Rusage {
    user_time: [i64; 2],
    system_time: [i64; 2],
    max_resident: c_long,
    rest: [c_long; 13],
}

extern "C" {
    fn setrlimit(resource: c_int, limit: *const Rlimit) -> c_int;
    fn wait4(pid: c_int, status: *mut c_int, options: c_int, usage: *mut Rusage) -> c_int;
    fn signal(signal: c_int, handler: usize) -> usize;
    fn raise(signal: c_int) -> c_int;
}

/// `ru_maxrss` is in kibibytes on Linux and in bytes on macOS.
#[cfg(target_os = "macos")]
const MAX_RESIDENT_UNIT: u64 = 1;
#[cfg(not(target_os = "macos"))]
const MAX_RESIDENT_UNIT: u64 = 1024;

/// Runs `command` under the data-size limit `cap`, waits for it, and reads its own peak resident memory.
pub fn run(mut command: Command, cap: Option<u64>) -> io::Result<Outcome> {
    if let Some(bytes) = cap {
        let limit = Rlimit {
            current: bytes,
            maximum: bytes,
        };
        // SAFETY: setrlimit is async-signal-safe and `limit` is moved into the closure, live for each call.
        unsafe {
            command.pre_exec(move || {
                if setrlimit(RLIMIT_DATA, &limit) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
    }
    let child = command.spawn()?;
    let pid = c_int::try_from(child.id())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "process id out of range"))?;
    let mut raw_status: c_int = 0;
    let mut usage = Rusage {
        user_time: [0; 2],
        system_time: [0; 2],
        max_resident: 0,
        rest: [0; 13],
    };
    loop {
        // SAFETY: `raw_status` and `usage` are live; `pid` is this process's own unwaited child.
        if unsafe { wait4(pid, &mut raw_status, 0, &mut usage) } == pid {
            break;
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(EINTR) {
            return Err(error);
        }
    }
    let status = ExitStatus::from_raw(raw_status);
    let peak_bytes = u64::try_from(usage.max_resident).unwrap_or(0) * MAX_RESIDENT_UNIT;
    let capped = if cap.is_some() && !status.success() {
        Capped::Unknown
    } else {
        Capped::No
    };
    Ok(Outcome {
        status,
        peak_bytes,
        capped,
    })
}

/// Ends the wrapper as the test ended: with its exit code, or by the signal that ended it, so nextest reads the test's result unchanged.
pub fn exit_like(status: ExitStatus) -> ! {
    if let Some(code) = status.code() {
        std::process::exit(code);
    }
    if let Some(number) = status.signal() {
        // SAFETY: restoring the default action and raising the signal end this process as the test's signal ended the test.
        unsafe {
            signal(number, SIG_DFL);
            raise(number);
        }
        std::process::exit(128 + number);
    }
    std::process::exit(1)
}
