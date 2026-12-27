//! Deterministic local OS IPC escalation sink server fixture supporting all seven [`OperatorEscalationSubstituteState`] states, lockstep virtual clock advancement, and optional scripted wire faults for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::settings::{
    EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
};

use super::interface::{ESCALATION_IPC_FRAME_PREFIX_BYTES, IPC_REQUEST_HEADER_PAYLOAD_BYTES};
#[cfg(test)]
pub(super) use super::mock_sink_faults::ScriptedSinkFault;
#[cfg(test)]
use super::mock_sink_faults::{HoldEnteredSignal, apply_scripted_fault};
use super::mock_sink_protocol::{
    ParsedAlertSummary, ParsedRequestHeader, SinkPreparedReply, SinkStoredEntry,
    evaluate_state_machine_reply, parse_alert_summary, parse_request_header,
};

static NEXT_SINK_FIXTURE_ID: AtomicU64 = AtomicU64::new(1_u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum ListenerCommand {
    Run,
    Pause,
    Shutdown,
}

impl ListenerCommand {
    pub(super) const ALL: [Self; 3] = [Self::Run, Self::Pause, Self::Shutdown];
}

const _: () = {
    assert!(ListenerCommand::ALL.len() == 3_usize);
};

struct SinkSharedState {
    command: ListenerCommand,
    listener_active: bool,
    startup_error: Option<String>,
    active_state: OperatorEscalationSubstituteState,
    current_unix_millis: u64,
    #[cfg(test)]
    scripted_fault: Option<ScriptedSinkFault>,
    #[cfg(test)]
    hold_entered: Arc<HoldEnteredSignal>,
    records: BTreeMap<StageIdempotencyKey, SinkStoredEntry>,
}

struct SinkControl {
    state: Mutex<SinkSharedState>,
    changed: Condvar,
}

/// Self-cleaning local OS IPC escalation sink fixture running on a dedicated single-threaded runtime joined on [`Drop`].
pub(super) struct LocalIpcEscalationSinkFixture {
    endpoint: EscalationSinkEndpoint,
    control: Arc<SinkControl>,
    server_thread: Mutex<Option<JoinHandle<()>>>,
}

impl LocalIpcEscalationSinkFixture {
    pub(super) fn start(initial_unix_millis: u64) -> Result<Self, String> {
        let fixture_id = NEXT_SINK_FIXTURE_ID.fetch_add(1_u64, Ordering::Relaxed);
        let endpoint = allocate_local_endpoint(fixture_id)?;
        let control = Arc::new(SinkControl {
            state: Mutex::new(SinkSharedState {
                command: ListenerCommand::Run,
                listener_active: false,
                startup_error: None,
                active_state: OperatorEscalationSubstituteState::Healthy,
                current_unix_millis: initial_unix_millis,
                #[cfg(test)]
                scripted_fault: None,
                #[cfg(test)]
                hold_entered: Arc::new(HoldEnteredSignal::new()),
                records: BTreeMap::new(),
            }),
            changed: Condvar::new(),
        });
        let thread_control = Arc::clone(&control);
        let thread_address = endpoint.address().to_owned();
        let thread_handle = std::thread::Builder::new()
            .name(format!("ct-esc-sink-{fixture_id}"))
            .spawn(move || run_sink_thread(thread_address, thread_control))
            .map_err(|err| format!("spawn_failed:{:?}", err.kind()))?;

        let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !guard.listener_active && guard.startup_error.is_none() {
            guard = control
                .changed
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if let Some(err) = guard.startup_error.clone() {
            drop(guard);
            let _ = thread_handle.join();
            return Err(err);
        }
        drop(guard);

        Ok(Self {
            endpoint,
            control,
            server_thread: Mutex::new(Some(thread_handle)),
        })
    }

    pub(super) fn endpoint(&self) -> &EscalationSinkEndpoint {
        &self.endpoint
    }

    pub(super) fn transition_state(
        &self,
        target_state: OperatorEscalationSubstituteState,
    ) -> OperatorEscalationSubstituteState {
        let want_paused =
            target_state == OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect;
        let (previous_state, need_wake) = {
            let mut guard = self
                .control
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let prev = guard.active_state;
            guard.active_state = target_state;
            let desired = if want_paused {
                ListenerCommand::Pause
            } else {
                ListenerCommand::Run
            };
            let wake = guard.listener_active && desired == ListenerCommand::Pause;
            guard.command = desired;
            self.control.changed.notify_all();
            (prev, wake)
        };
        if need_wake {
            wake_listener_endpoint(&self.endpoint);
        }
        let mut guard = self
            .control
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while guard.listener_active == want_paused && guard.startup_error.is_none() {
            if want_paused {
                let (next_guard, _) = self
                    .control
                    .changed
                    .wait_timeout(guard, std::time::Duration::from_millis(5))
                    .unwrap_or_else(PoisonError::into_inner);
                guard = next_guard;
                if guard.listener_active && guard.startup_error.is_none() {
                    drop(guard);
                    wake_listener_endpoint(&self.endpoint);
                    guard = self
                        .control
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                }
            } else {
                guard = self
                    .control
                    .changed
                    .wait(guard)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
        previous_state
    }

    pub(super) fn set_virtual_clock_unix_millis(&self, updated_unix_millis: u64) {
        let mut guard = self
            .control
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.current_unix_millis = updated_unix_millis;
    }

    #[cfg(test)]
    pub(super) fn set_scripted_fault(&self, fault: Option<ScriptedSinkFault>) {
        let state = &self.control.state;
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.scripted_fault = fault;
        guard.hold_entered = Arc::new(HoldEnteredSignal::new());
    }

    #[cfg(test)]
    pub(super) fn hold_entered_signal(&self) -> Arc<HoldEnteredSignal> {
        let state = &self.control.state;
        let guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.hold_entered)
    }
}

impl Drop for LocalIpcEscalationSinkFixture {
    fn drop(&mut self) {
        {
            let mut guard = self
                .control
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.command = ListenerCommand::Shutdown;
            self.control.changed.notify_all();
        }
        loop {
            let still_active = {
                let guard = self
                    .control
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.listener_active
            };
            if !still_active {
                break;
            }
            wake_listener_endpoint(&self.endpoint);
            let guard = self
                .control
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !guard.listener_active {
                break;
            }
            let _ = self
                .control
                .changed
                .wait_timeout(guard, std::time::Duration::from_millis(5));
        }
        let handle = self
            .server_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(join_handle) = handle {
            let _ = join_handle.join();
        }
        cleanup_unix_socket_path(&self.endpoint);
    }
}

fn allocate_local_endpoint(fixture_id: u64) -> Result<EscalationSinkEndpoint, String> {
    let pid = std::process::id();
    #[cfg(windows)]
    let params = EscalationSinkEndpointParams {
        transport: EscalationSinkTransportKind::WindowsNamedPipe,
        address: format!(r"\\.\pipe\ct-esc-{pid}-{fixture_id}"),
    };
    #[cfg(unix)]
    let params = {
        let candidate = std::env::temp_dir().join(format!("ct-esc-{pid}-{fixture_id}.sock"));
        let candidate_str = candidate.to_string_lossy().into_owned();
        let address = if candidate_str.len() <= crate::settings::MAX_UNIX_SOCKET_ENDPOINT_BYTES {
            candidate_str
        } else {
            format!("/tmp/ct-esc-{pid}-{fixture_id}.sock")
        };
        EscalationSinkEndpointParams {
            transport: EscalationSinkTransportKind::UnixDomainSocket,
            address,
        }
    };
    EscalationSinkEndpoint::try_new(params).map_err(|err| format!("endpoint_invalid:{err}"))
}

#[cfg(unix)]
fn cleanup_unix_socket_path(endpoint: &EscalationSinkEndpoint) {
    let _ = std::fs::remove_file(endpoint.address());
}

#[cfg(windows)]
fn cleanup_unix_socket_path(_endpoint: &EscalationSinkEndpoint) {}

#[cfg(windows)]
fn wake_listener_endpoint(endpoint: &EscalationSinkEndpoint) {
    let _ = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(endpoint.address());
}

#[cfg(unix)]
fn wake_listener_endpoint(endpoint: &EscalationSinkEndpoint) {
    let _ = std::os::unix::net::UnixStream::connect(endpoint.address());
}

fn run_sink_thread(address: String, control: Arc<SinkControl>) {
    loop {
        let command = {
            let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
            while guard.command == ListenerCommand::Pause {
                guard.listener_active = false;
                control.changed.notify_all();
                guard = control
                    .changed
                    .wait(guard)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            guard.command
        };
        if command == ListenerCommand::Shutdown {
            let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.listener_active = false;
            control.changed.notify_all();
            return;
        }

        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.startup_error = Some(format!("runtime_build_failed:{:?}", err.kind()));
                guard.listener_active = false;
                control.changed.notify_all();
                return;
            }
        };
        runtime.block_on(run_active_listener(&address, &control));
        drop(runtime);
        let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.listener_active = false;
        control.changed.notify_all();
        if guard.startup_error.is_some() || guard.command == ListenerCommand::Shutdown {
            return;
        }
    }
}

fn current_command(control: &SinkControl) -> ListenerCommand {
    let guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
    guard.command
}

async fn abort_and_drain_tasks(tasks: &mut tokio::task::JoinSet<()>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[cfg(windows)]
async fn run_active_listener(address: &str, control: &Arc<SinkControl>) {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut server = match ServerOptions::new()
        .first_pipe_instance(true)
        .create(address)
    {
        Ok(srv) => srv,
        Err(err) => {
            let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.startup_error = Some(format!("pipe_create_failed:{:?}", err.kind()));
            return;
        }
    };

    {
        let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.listener_active = true;
        control.changed.notify_all();
    }

    let mut tasks = tokio::task::JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        if current_command(control) != ListenerCommand::Run {
            let _ = server.disconnect();
            drop(server);
            abort_and_drain_tasks(&mut tasks).await;
            return;
        }
        if server.connect().await.is_err() {
            if current_command(control) != ListenerCommand::Run {
                let _ = server.disconnect();
                drop(server);
                abort_and_drain_tasks(&mut tasks).await;
                return;
            }
            let next_server = ServerOptions::new().create(address);
            let _ = server.disconnect();
            drop(server);
            match next_server {
                Ok(srv) => {
                    server = srv;
                    tokio::task::yield_now().await;
                    continue;
                }
                Err(_) => {
                    abort_and_drain_tasks(&mut tasks).await;
                    return;
                }
            }
        }
        if current_command(control) != ListenerCommand::Run {
            let _ = server.disconnect();
            drop(server);
            abort_and_drain_tasks(&mut tasks).await;
            return;
        }

        let connected = server;
        let next_server = ServerOptions::new().create(address);
        let conn_control = Arc::clone(control);
        tasks.spawn(async move {
            handle_sink_connection(connected, &conn_control).await;
        });
        match next_server {
            Ok(srv) => server = srv,
            Err(_) => {
                abort_and_drain_tasks(&mut tasks).await;
                return;
            }
        }
    }
}

#[cfg(unix)]
async fn run_active_listener(address: &str, control: &Arc<SinkControl>) {
    use tokio::net::UnixListener;

    let _ = std::fs::remove_file(address);
    let listener = match UnixListener::bind(address) {
        Ok(sock) => sock,
        Err(err) => {
            let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.startup_error = Some(format!("unix_bind_failed:{:?}", err.kind()));
            return;
        }
    };

    {
        let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.listener_active = true;
        control.changed.notify_all();
    }

    let mut tasks = tokio::task::JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        if current_command(control) != ListenerCommand::Run {
            drop(listener);
            let _ = std::fs::remove_file(address);
            abort_and_drain_tasks(&mut tasks).await;
            return;
        }
        let stream = match listener.accept().await {
            Ok((stream, _peer)) => stream,
            Err(_) => {
                if current_command(control) != ListenerCommand::Run {
                    drop(listener);
                    let _ = std::fs::remove_file(address);
                    abort_and_drain_tasks(&mut tasks).await;
                    return;
                }
                tokio::task::yield_now().await;
                continue;
            }
        };
        if current_command(control) != ListenerCommand::Run {
            drop(stream);
            drop(listener);
            let _ = std::fs::remove_file(address);
            abort_and_drain_tasks(&mut tasks).await;
            return;
        }
        let conn_control = Arc::clone(control);
        tasks.spawn(async move {
            handle_sink_connection(stream, &conn_control).await;
        });
    }
}

async fn handle_sink_connection<S>(mut stream: S, control: &SinkControl)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut prefix = [0_u8; ESCALATION_IPC_FRAME_PREFIX_BYTES];
    loop {
        match tokio::time::timeout(
            std::time::Duration::from_millis(10),
            stream.read_exact(&mut prefix),
        )
        .await
        {
            Ok(Ok(_)) => break,
            Ok(Err(_)) => return,
            Err(_elapsed) => {
                if current_command(control) != ListenerCommand::Run {
                    return;
                }
            }
        }
    }
    let header_len = usize::try_from(u32::from_le_bytes(prefix)).unwrap_or(0_usize);
    if header_len != IPC_REQUEST_HEADER_PAYLOAD_BYTES {
        return;
    }
    let mut header_buf = [0_u8; IPC_REQUEST_HEADER_PAYLOAD_BYTES];
    if stream.read_exact(&mut header_buf).await.is_err() {
        return;
    }
    let Some(header) = parse_request_header(&header_buf) else {
        return;
    };

    let alert_summary = if header.has_alert_frame {
        let mut alert_prefix = [0_u8; ESCALATION_IPC_FRAME_PREFIX_BYTES];
        if stream.read_exact(&mut alert_prefix).await.is_err() {
            return;
        }
        let alert_len = usize::try_from(u32::from_le_bytes(alert_prefix)).unwrap_or(0_usize);
        if alert_len == 0_usize || alert_len > crate::settings::MAX_ESCALATION_ALERT_FRAME_BYTES {
            return;
        }
        let mut alert_buf = vec![0_u8; alert_len];
        if stream.read_exact(&mut alert_buf).await.is_err() {
            return;
        }
        match parse_alert_summary(&alert_buf) {
            Some(summary) => Some(summary),
            None => return,
        }
    } else {
        None
    };

    let reply = process_sink_request(control, &header, alert_summary.as_ref());
    match reply {
        SinkPreparedReply::DropConnection => {}
        #[cfg(test)]
        SinkPreparedReply::HoldOpenUntilClientCloses => {
            let mut drain = [0_u8; 16];
            loop {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(10),
                    stream.read(&mut drain),
                )
                .await
                {
                    Ok(Ok(0_usize)) | Ok(Err(_)) => break,
                    Ok(Ok(_)) => {}
                    Err(_elapsed) => {
                        if current_command(control) != ListenerCommand::Run {
                            break;
                        }
                    }
                }
            }
        }
        SinkPreparedReply::SendBytes(bytes) => {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.flush().await;
        }
    }
}

fn process_sink_request(
    control: &SinkControl,
    header: &ParsedRequestHeader,
    alert_summary: Option<&ParsedAlertSummary>,
) -> SinkPreparedReply {
    let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
    #[cfg(test)]
    if let Some(scripted) = guard.scripted_fault {
        let now = guard.current_unix_millis;
        let reply = apply_scripted_fault(scripted, header, alert_summary, now);
        if matches!(reply, SinkPreparedReply::HoldOpenUntilClientCloses) {
            let signal = Arc::clone(&guard.hold_entered);
            drop(guard);
            signal.mark_entered();
        }
        return reply;
    }
    let active_state = guard.active_state;
    let current_ts = guard.current_unix_millis;
    evaluate_state_machine_reply(
        active_state,
        current_ts,
        &mut guard.records,
        header,
        alert_summary,
    )
}
