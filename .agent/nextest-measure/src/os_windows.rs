//! Windows: runs the test in a job object of its own, which caps and measures the committed memory of the test and every process it starts.
//! Contract: ../interaction.spec.md, "run (Windows)".

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Command, ExitStatus};
use std::ptr;

use crate::receipt::Capped;
use crate::Outcome;

type Handle = *mut c_void;
type Bool = i32;

const JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION: i32 = 7;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const RESUME_FAILED: u32 = u32::MAX;

#[repr(C)]
#[derive(Default)]
struct BasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimitInformation {
    basic: BasicLimitInformation,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct AssociateCompletionPort {
    completion_key: *mut c_void,
    completion_port: Handle,
}

#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_process_id: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, length: u32) -> Bool;
    fn QueryInformationJobObject(
        job: Handle,
        class: i32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> Bool;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
    fn CreateIoCompletionPort(file: Handle, existing: Handle, key: usize, threads: u32) -> Handle;
    fn GetQueuedCompletionStatus(
        port: Handle,
        bytes: *mut u32,
        key: *mut usize,
        overlapped: *mut *mut c_void,
        timeout_ms: u32,
    ) -> Bool;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> Bool;
    fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> Bool;
    fn OpenThread(access: u32, inherit: Bool, thread_id: u32) -> Handle;
    fn ResumeThread(thread: Handle) -> u32;
    fn TerminateProcess(process: Handle, exit_code: u32) -> Bool;
    fn CloseHandle(handle: Handle) -> Bool;
}

fn check(succeeded: bool) -> io::Result<()> {
    if succeeded {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A job with a completion port for its messages and, when `cap` is set, a limit on the job's committed memory.
fn new_job(cap: Option<u64>) -> io::Result<(Handle, Handle)> {
    // SAFETY: each call receives null or a pointer to a live value of the size passed with it.
    unsafe {
        let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
        check(!job.is_null())?;
        let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1);
        check(!port.is_null())?;
        let association = AssociateCompletionPort {
            completion_key: job,
            completion_port: port,
        };
        let associated = SetInformationJobObject(
            job,
            JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION,
            ptr::addr_of!(association).cast(),
            size_of::<AssociateCompletionPort>() as u32,
        );
        check(associated != 0)?;
        if let Some(bytes) = cap {
            let mut limits = ExtendedLimitInformation::default();
            limits.basic.limit_flags = JOB_OBJECT_LIMIT_JOB_MEMORY;
            limits.job_memory_limit = usize::try_from(bytes).unwrap_or(usize::MAX);
            let limited = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ptr::addr_of!(limits).cast(),
                size_of::<ExtendedLimitInformation>() as u32,
            );
            check(limited != 0)?;
        }
        Ok((job, port))
    }
}

/// Resumes every thread of the suspended process `process_id`: the one thread a process started suspended holds.
fn resume_threads(process_id: u32) -> io::Result<()> {
    // SAFETY: the snapshot and thread handles are checked before use and closed once; the entry's size is set before the first call.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        check(snapshot != INVALID_HANDLE_VALUE)?;
        let mut entry = ThreadEntry32 {
            size: size_of::<ThreadEntry32>() as u32,
            usage: 0,
            thread_id: 0,
            owner_process_id: 0,
            base_priority: 0,
            delta_priority: 0,
            flags: 0,
        };
        let mut resumed = 0_u32;
        let mut more = Thread32First(snapshot, &mut entry) != 0;
        let mut outcome = Ok(());
        while more && outcome.is_ok() {
            if entry.owner_process_id == process_id {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.thread_id);
                outcome = check(!thread.is_null()).and_then(|()| {
                    let result = check(ResumeThread(thread) != RESUME_FAILED);
                    CloseHandle(thread);
                    result
                });
                resumed += 1;
            }
            more = Thread32Next(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        outcome?;
        if resumed == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the suspended test process has no thread to resume",
            ));
        }
        Ok(())
    }
}

/// The highest committed memory, in bytes, of the job's processes taken together since the job was created.
fn peak_job_memory(job: Handle) -> io::Result<u64> {
    let mut limits = ExtendedLimitInformation::default();
    // SAFETY: `limits` is live and its size is passed with it.
    let queried = unsafe {
        QueryInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ptr::addr_of_mut!(limits).cast(),
            size_of::<ExtendedLimitInformation>() as u32,
            ptr::null_mut(),
        )
    };
    check(queried != 0)?;
    Ok(limits.peak_job_memory_used as u64)
}

/// Whether the job's completion port holds the message that the job reached its memory limit.
fn memory_limit_reached(port: Handle) -> bool {
    let mut message = 0_u32;
    let mut key = 0_usize;
    let mut overlapped: *mut c_void = ptr::null_mut();
    let mut reached = false;
    // SAFETY: every out-pointer is live; a zero timeout returns at once when the port is empty.
    while unsafe { GetQueuedCompletionStatus(port, &mut message, &mut key, &mut overlapped, 0) }
        != 0
    {
        reached |= message == JOB_OBJECT_MSG_JOB_MEMORY_LIMIT;
    }
    reached
}

/// Runs `command` in a job of its own, started suspended so it and every process it starts are inside the job from its first instruction.
pub fn run(mut command: Command, cap: Option<u64>) -> io::Result<Outcome> {
    let (job, port) = new_job(cap)?;
    command.creation_flags(CREATE_SUSPENDED);
    let mut child = command.spawn()?;
    let process = child.as_raw_handle() as Handle;
    // SAFETY: `job` and `process` are live handles.
    let started = check(unsafe { AssignProcessToJobObject(job, process) } != 0)
        .and_then(|()| resume_threads(child.id()));
    if let Err(error) = started {
        // SAFETY: `process` is live; the child is ended so no suspended process is left behind.
        unsafe { TerminateProcess(process, 1) };
        let _ = child.wait();
        return Err(error);
    }
    let status = child.wait()?;
    let peak_bytes = peak_job_memory(job)?;
    let capped = if memory_limit_reached(port) {
        Capped::Yes
    } else {
        Capped::No
    };
    // SAFETY: each handle is live and closed once; the job does not end its processes when closed.
    unsafe {
        CloseHandle(port);
        CloseHandle(job);
    }
    Ok(Outcome {
        status,
        peak_bytes,
        capped,
    })
}

/// Ends the wrapper with the test's own exit code, so nextest reads the test's result unchanged.
pub fn exit_like(status: ExitStatus) -> ! {
    std::process::exit(status.code().unwrap_or(1))
}
