//! `Send`-future `IOperatorEscalationPort` (`escalate_incident`, `reconcile_incident`) process-boundary adapter over injected `idempotency-store-port/call` and `clock-port/call` enforcing key-deduplicated `resumable` unresolvable-lease and compensation-failure escalation across local OS IPC alongside `operator-escalation-port` producer, consumer, and port contract verification.
//!
//! This top-level adapter folder sits above [`crate::settings`], [`crate::declaration`], and [`crate::error`] inside `adapter-operator-escalation-ipc` with zero production edges to sibling concrete or adapter packages, zero direct operating-system clock reads, zero secret or single-use wrappers, and zero leaked `tokio` or OS socket/pipe types on any public surface.
//! It cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//! Also cross-references [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`operator_escalation_port::declaration`], [`operator_escalation_port::error`], [`operator_escalation_port::port`], [`operator_escalation_port::acceptance`], [`operator_escalation_port::call`], and [`operator_escalation_port::reconcile`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = " Also cross-references [`clock_port::port_substitute`], [`idempotency_store_port::port_substitute`], and [`operator_escalation_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `XA-03@v3`
//! - `XA-04@v5`
//! - `RO-05@v3`
//! - `XA-10@v3`
//!
//! Architectural surface and owned types (strictly one adapter class `IpcOperatorEscalationAdapter` with zero sibling standalone exported functions, zero production `Default` derives, zero shared leading prefix word or trailing suffix word across every closed enum's variants, and zero leaked `tokio`, `std::io`, or OS socket/pipe types):
//! - Framing, child-key derivation, bounded in-process cache, and instrumentation span constants:
//!   - Local IPC protocol version and fixed control-frame widths: `IPC_ESCALATION_WIRE_VERSION_V1` (`1_u8`), `IPC_REQUEST_HEADER_PAYLOAD_BYTES` (`189`, exact sum of `1`-byte wire version, `1`-byte operation tag, `1`-byte `OperatorEscalationAlertFormDescriptor` wire code, `105`-byte `StageIdempotencyKey`, `8`-byte `FencingToken` sequence, `64`-byte `InputFingerprint`, `8`-byte `dispatched_at_unix_millis`, and `1`-byte alert-frame presence flag), `IPC_RESPONSE_STATUS_PAYLOAD_BYTES` (`11`, exact sum of `1`-byte wire version, `1`-byte status tag, `1`-byte detail code, and `8`-byte auxiliary timestamp or fencing sequence), and `ESCALATION_IPC_FRAME_PREFIX_BYTES` (`4` from [`crate::settings`]).
//!     Rationale: separating fixed-size control headers from the length-prefixed canonical alert and receipt payload frames ensures that `MIN_ESCALATION_ALERT_FRAME_BYTES` (`8_196 = 4 + 8_192`) and `MIN_ESCALATION_RECEIPT_FRAME_BYTES` (`197 = 4 + 193`) from [`crate::settings`] accommodate every valid `V1` alert and receipt encoding without header-overhead collisions while enforcing pre-parse allocation ceilings before reading variable-length frames.
//!   - Deterministic `SagaRun` child-key derivation label: `SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL` (`b"adapter.operator_escalation_ipc.stage_lease"`).
//!     Rationale: [`crate::declaration`] confines `IpcEscalationIdempotencyStoreSelection` to `IdempotencyRecordTableKind::StageLeasesAndOutcomes` (which admits `ExecutionIdempotencyScopeKind` scopes alone and refuses `IdempotencyScopeKind::SagaRun`), whereas `OperatorEscalationIncidentKind` admits `IdempotencyScopeKind::SagaRun` on both `UnresolvableLease` and `CompensationFailure`; mapping `StageIdempotencyKey::into_narrowing()` `Execution(key)` directly and `SagaRun(run_key)` deterministically via `StageIdempotencyKey::derive_child` (`IdempotencyScopeKind::InnerFamilyCall`) preserves idempotent key deduplication across retries without widening store table authority.
//!   - Bounded in-process pending-alert cache ceiling: `MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES` (`256`).
//!     Rationale: `IpcEscalationIdempotencyStoreSelection` in [`crate::declaration`] holds zero single-use custody slots (`requires_single_use_custody() == false`), so retaining a bounded secret-free in-process cache of `(alert_form, alert_fingerprint, wire_alert_bytes)` evicted immediately on settlement or refusal enables same-process `ResumeByKey` recovery after an interrupted pre-sink dispatch while bounding adapter memory strictly (`256` entries).
//!   - Direct workspace `tracing` span names: `IPC_ESCALATE_SPAN_NAME` (`"adapter_operator_escalation_ipc.escalate_incident"`) and `IPC_RECONCILE_SPAN_NAME` (`"adapter_operator_escalation_ipc.reconcile_incident"`).
//! - Uniquely owned secret-free post-fold construction error `IpcOperatorEscalationAdapterSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, separate from runtime `OperatorEscalationError`, `IpcOperatorEscalationSettingsError`, and `IpcOperatorEscalationDeclarationError`, `XA-04`, `RO-05`):
//!   - `OverrideMemberIdentifierMismatch { actual_identifier: OperatorEscalationIdentifier }` — `member_declaration_override` targets a member identifier other than `OperatorEscalationIdentifier::Ipc`;
//!   - `OverrideInnerDependenciesMismatch` — `member_declaration_override` alters `declared_inner_dependencies` from `OperatorEscalationIdentifier::Ipc`'s fixed `{ IdempotencyStore, ProcessClock }` set;
//!   - `OverrideAcceptedFormsWidened` — `member_declaration_override` attempts to admit alert forms outside `declaration.member_declaration().accepted_incident_alert_forms()`;
//!   - `AllZeroDigestSecretMaterial` — `digest_witness.key_secret` carries all-zero bytes;
//!   - `EmptyDigestKey` — `digest_witness.digest_key` is empty;
//!   - `DigestKeyExceedsMaximum { actual_bytes: usize, max_bytes: usize }` — `digest_witness.digest_key.len()` exceeds `MAX_DIGEST_KEY_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`];
//!   - `TranscriptContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }` — `digest_witness.transcript_context.len()` exceeds `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` from [`operator_escalation_port::declaration`];
//!   - `MissingIdempotencyStoreMember { expected_identifier: IdempotencyStoreIdentifier }` — `idempotency_store.members` lacks a matching `IdempotencyStoreIdentifier::Redb` registration;
//!   - `IncompatibleIdempotencyStoreDeclaration { refusal: Box<IdempotencyStoreCompositionRefusal> }` — wired `idempotency-store-port` member declaration fails `accept_idempotency_store_forms` against `declaration.idempotency_store_selection().plan_params()` (exposed via `std::error::Error::source` unchanged);
//!   - `MissingClockMember { expected_identifier: ClockIdentifier }` — `clock.members` lacks a matching `ClockIdentifier::OsClock` registration;
//!   - `IncompatibleClockDeclaration { required_scope: ClockAuthorityScope, granted_scope: ClockAuthorityScope }` — wired `clock-port` member declaration fails to grant `ClockAuthorityScope::WallAndMonotonicReadOnly` or lacks `ClockRequestForm::WallClockSample` or `ClockRequestForm::MonotonicSample`.
//! - Adapter constructor parameter struct, named return alias, and adapter struct (`Send + Sync + 'static`, zero `Default`, zero `Clone` because `CallClockDeps` uniquely owns `Box<dyn IClockPort>`):
//!   - `IpcOperatorEscalationAdapterConstructorParams` (`!Clone`, secret-free metadata-only `std::fmt::Debug`, `Send + Sync + 'static`; `{ pub declaration: IpcOperatorEscalationDeclaration, pub member_declaration_override: Option<OperatorEscalationMemberDeclaration>, pub digest_witness: EscalationDigestKeyMaterial, pub idempotency_store: IdempotencyStoreCallDeps, pub clock: CallClockDeps }` over [`crate::declaration`], [`operator_escalation_port::declaration`], [`operator_escalation_port::reconcile`], [`idempotency_store_port::call`], and [`clock_port::call`]).
//!     Rationale: supplies the admitted `IpcOperatorEscalationDeclaration`, optional monotonic least-authority alert-form narrowing, keyed-digest witness material, and the two declared inner family call dependency tables (`idempotency-store-port/call` and `clock-port/call`) once at post-fold composition-root construction with zero unused handles.
//!   - `IpcOperatorEscalationAdapterReturn` (`Result<IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterSetupError>`).
//!   - `IpcOperatorEscalationAdapter` (`!Clone`, secret-free metadata-only `std::fmt::Debug` omitting raw sink endpoint strings and raw `digest_witness` bytes, `Send + Sync + 'static`, private fields), constructed exclusively via `IpcOperatorEscalationAdapter::try_new(params: IpcOperatorEscalationAdapterConstructorParams) -> IpcOperatorEscalationAdapterReturn`, exposing `pub const fn declaration(&self) -> &IpcOperatorEscalationDeclaration` and `pub const fn effective_member_declaration(&self) -> &OperatorEscalationMemberDeclaration`, and implementing `IOperatorEscalationPort` from [`operator_escalation_port::port`] (`escalate_incident` and `reconcile_incident`).
//! - Private non-blocking local IPC transport, wire protocol, `193`-byte `V1` settled receipt framing, and single-mutex cache discipline:
//!   - Platform-native non-blocking local IPC via private `tokio::net::UnixStream` (`#[cfg(unix)]` on `EscalationSinkTransportKind::UnixDomainSocket`) and `tokio::net::windows::named_pipe::ClientOptions` (`#[cfg(windows)]` on `EscalationSinkTransportKind::WindowsNamedPipe`), failing cross-platform transport mismatches closed as `IpcTransportPhase::ConnectBeforeTransmit` with `IpcTransportFailureKind::EndpointMissing` (`PreEffectFailure`) and running every connect and frame exchange under `tokio::time::timeout(self.declaration.settings().call_deadline(), ...)` with zero thread-blocking calls and zero lock guards or span guards held across `.await`.
//!   - Bounded in-process pending-alert cache synchronized under one single private `std::sync::Mutex<BTreeMap<StageIdempotencyKey, ...>>` (recovering poisoned guards via `std::sync::PoisonError::into_inner`, inserting or evicting inside a synchronous block that drops the guard strictly before any `.await` point, and refusing insertion past `MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES` by evicting the oldest entry only after settled records are absent — never panicking or expanding unboundedly).
//!   - Canonical `OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES` (`193`-byte) `SettledOutputSlot` framing at `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` (`0_u16`, `OutputSlotCustodyMode::PublicMultiUse`) matching [`operator_escalation_port::reconcile`]'s exact `V1` byte layout so settled receipts written by `escalate_incident` and reconciled by `reconcile_operator_escalation` interoperate identically.
//!   - Direct workspace `tracing` instrumentation (`IPC_ESCALATE_SPAN_NAME` and `IPC_RECONCILE_SPAN_NAME` attached via `tracing::Instrument::instrument`) carrying `run_key_scope`, `run_key_issued_at_unix_millis`, `stage_id`, and `member_id`, emitting secret-free structured outcome events (zero duration or timer fields — the collector timestamps spans and events — while retaining operational synchronous no-deadline `clock-port/call` `read_clock` `WallClockSample` reads solely for dispatch and settlement timestamps, plus canonical `.name()` spellings of `OperatorEscalationDisposition`, optional `OperatorEscalationRefusalKind`, `DegradedDependencyKind`, `OperatorRecoveryAction`, and alert/receipt form descriptors, never raw sink endpoints, raw OS errors, or secret bytes) and setting-named events (`"call_deadline_millis"`, `"max_alert_frame_bytes"`, `"max_receipt_frame_bytes"`, `"max_operator_escalation_alert_encoded_bytes"`, and `"timing_policy.lease_duration_millis"`).
//!   - Instrumentation assertions in `#[cfg(test)]` tests capture and verify all spans, outcome events, and setting-named events exclusively through the `telemetry-capture` crate (`[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` calls).
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and deterministic local IPC port-contract subject harness:
//!   - `IpcOperatorEscalationAdapterConstructorParamsOverrides` (`Default`, secret-free `Debug`) and `build_ipc_operator_escalation_adapter_constructor_params` (defaulting `declaration` via `build_ipc_operator_escalation_declaration`, `digest_witness` via `build_escalation_digest_key_material`, `idempotency_store` via `IdempotencyStorePortSubstitute` from `idempotency_store_port::port_substitute`, and `clock` via `ClockPortSubstitute` from `clock_port::port_substitute`), plus `build_ipc_operator_escalation_adapter`.
//!   - Deterministic local IPC escalation sink server fixture (binding an ephemeral OS local Unix socket on Unix or unique local Windows named pipe on Windows, torn down cleanly on `Drop`), paired with `IpcOperatorEscalationAdapterSubjectFactory` (implementing `IOperatorEscalationPortContractSubjectFactory` from `operator_escalation_port::port_substitute`) and `IpcOperatorEscalationAdapterFaultController` (implementing `IOperatorEscalationPortContractController`, transitioning the local IPC sink fixture across all seven `OperatorEscalationSubstituteState` states and advancing `ClockPortSubstitute`, `IdempotencyStorePortSubstitute`, and local IPC sink virtual clocks in lockstep without wall-clock sleeps), exercised by `run_operator_escalation_producer_contract`, `run_operator_escalation_consumer_contract`, deterministic `run_operator_escalation_port_contract` (`FullFaultAndLeaseInjection`), and an `#[ignore]` out-of-band live verification test (`LiveServiceReachableOnly`).
//!
//! Branches (`IpcOperatorEscalationAdapterSetupError::fmt` for `std::fmt::Display`, `std::error::Error::source`, and secret-free `Debug` on `IpcOperatorEscalationAdapterConstructorParams` and `IpcOperatorEscalationAdapter`):
//! - `BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed variant of `IpcOperatorEscalationAdapterSetupError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms renders canonical `.name()` identifier spellings and numeric bounds without raw secret bytes or sink endpoints (`XA-04`, `RO-05`), and `Error::source` returns `Some(refusal.as_ref())` on `IncompatibleIdempotencyStoreDeclaration` and `None` on all locally originated setup refusal variants.
//!   Dependency: closed identifier `.name()` accessors across [`operator_escalation_port::declaration`], [`idempotency_store_port::declaration`], and [`clock_port::declaration`], `IdempotencyStoreCompositionRefusal::fmt` in [`idempotency_store_port::acceptance`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free setup refusal summary returning `std::fmt::Result` from `Display::fmt` and returns `Option<&(dyn std::error::Error + 'static)>` from `Error::source`.
//! - `BRANCH-ADAPTER-DEBUG-SECRET-FREE`: Condition: `IpcOperatorEscalationAdapterConstructorParams` or `IpcOperatorEscalationAdapter` is formatted via `std::fmt::Debug`.
//!   Decision: formats `OperatorEscalationIdentifier::Ipc`, `effective_member_declaration`, `idempotency_store_selection`, `clock_selection`, `settings.sink_endpoint().transport()`, numeric frame/deadline bounds, and `EscalationDigestKeyMaterial`'s form-descriptor-only `Debug` via `DebugStruct::finish_non_exhaustive`, omitting raw sink endpoint addresses and raw `digest_witness` secret or digest-key bytes (`XA-04`).
//!   Dependency: `std::fmt::Formatter::debug_struct`, `EscalationDigestKeyMaterial::fmt`, and [`crate::settings`] / [`crate::declaration`] metadata accessors.
//!   Outcome: writes secret-free metadata-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`IpcOperatorEscalationAdapter::try_new`, `declaration`, and `effective_member_declaration`):
//! - `BRANCH-TRY-NEW-OVERRIDE-INVALID`: Condition: `params.member_declaration_override` is `Some(override_decl)` whose `identifier()` differs from `OperatorEscalationIdentifier::Ipc`, whose `declared_inner_dependencies()` differs from `params.declaration.member_declaration().declared_inner_dependencies()`, or whose `accepted_incident_alert_forms()` is not a subset of `params.declaration.member_declaration().accepted_incident_alert_forms()`.
//!   Decision: enforces monotonic least-authority narrowing on `OperatorEscalationIdentifier::Ipc` declarations ahead of digest-witness and collaborator validation.
//!   Dependency: `OperatorEscalationMemberDeclaration::identifier`, `OperatorEscalationMemberDeclaration::declared_inner_dependencies`, and `OperatorEscalationMemberDeclaration::accepted_incident_alert_forms` in [`operator_escalation_port::declaration`].
//!   Outcome: returns `Err(IpcOperatorEscalationAdapterSetupError::OverrideMemberIdentifierMismatch { actual_identifier })`, `Err(OverrideInnerDependenciesMismatch)`, or `Err(OverrideAcceptedFormsWidened)`.
//! - `BRANCH-TRY-NEW-DIGEST-WITNESS-INVALID`: Condition: member-declaration override passes, and `params.digest_witness.key_secret.expose_secret_bytes()` is all-zero (checked via non-short-circuiting byte fold), `params.digest_witness.digest_key.is_empty()`, `params.digest_witness.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH`, or `params.digest_witness.transcript_context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
//!   Decision: refuses degenerate or out-of-bounds keyed-digest witness parameters ahead of collaborator checks without exposing raw secret bytes (`XA-04`).
//!   Dependency: `SecretWrapper::expose_secret_bytes` in [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(AllZeroDigestSecretMaterial)`, `Err(EmptyDigestKey)`, `Err(DigestKeyExceedsMaximum { actual_bytes, max_bytes })`, or `Err(TranscriptContextExceedsMaximum { actual_bytes, max_bytes })`.
//! - `BRANCH-TRY-NEW-IDEMPOTENCY-STORE-MISSING-OR-INCOMPATIBLE`: Condition: override and digest-witness checks pass, and `params.idempotency_store.members.get(&store_id)` (`IdempotencyStoreIdentifier::Redb`) is `None`, has a mismatched `declaration.identifier()`, or fails `accept_idempotency_store_forms` against `params.declaration.idempotency_store_selection().plan_params()`.
//!   Decision: verifies at post-fold construction that the injected `idempotency-store-port/call` table carries the declared `Redb` store member admitting `StageLeasesAndOutcomes`, `{ AcquireStageLease, ResumeStageByKey, RenewStageLease, SettleStageOutcome }`, and the admitted `RetentionAndLeasePolicy` (`XA-03`).
//!   Dependency: `BTreeMap::get`, `IpcEscalationIdempotencyStoreSelection::identifier` and `plan_params` in [`crate::declaration`], and `accept_idempotency_store_forms` in [`idempotency_store_port::acceptance`].
//!   Outcome: returns `Err(MissingIdempotencyStoreMember { expected_identifier })` or `Err(IncompatibleIdempotencyStoreDeclaration { refusal: Box::new(refusal) })`.
//! - `BRANCH-TRY-NEW-CLOCK-MISSING-OR-INCOMPATIBLE`: Condition: prior checks pass, and `params.clock.members.get(&clock_id)` (`ClockIdentifier::OsClock`) is `None`, has a mismatched `declaration.identifier()`, lacks `ClockAuthorityScope::WallAndMonotonicReadOnly` containment (`!granted_authority_scope.permits_scope(required_scope)`), or does not accept both `ClockRequestForm::WallClockSample` and `ClockRequestForm::MonotonicSample`.
//!   Decision: verifies at post-fold construction that the injected `clock-port/call` table grants read-only wall-clock and monotonic sampling authority matching `IpcEscalationClockSelection` in [`crate::declaration`] without requesting wait authority (`XA-03`, `RO-05`).
//!   Dependency: `BTreeMap::get`, `IpcEscalationClockSelection` accessors in [`crate::declaration`], `ClockAuthorityScope::permits_scope`, and `ClockDeclaration::accepts_request_form` in [`clock_port::declaration`].
//!   Outcome: returns `Err(MissingClockMember { expected_identifier })` or `Err(IncompatibleClockDeclaration { required_scope, granted_scope })`.
//! - `BRANCH-TRY-NEW-VALID`: Condition: optional override, `digest_witness`, injected `idempotency-store-port/call` table, and injected `clock-port/call` table all pass validation.
//!   Decision: seals `declaration`, `effective_member_declaration`, `digest_witness`, `idempotency_store`, `clock`, and an empty bounded pending-alert `Mutex<BTreeMap<StageIdempotencyKey, ...>>` inside private fields of `IpcOperatorEscalationAdapter`.
//!   Dependency: `std::sync::Mutex::new`.
//!   Outcome: returns `Ok(IpcOperatorEscalationAdapter)`.
//! - `BRANCH-ADAPTER-INSPECT`: Condition: `IpcOperatorEscalationAdapter` borrowed by shared reference via `declaration(&self)` or `effective_member_declaration(&self)`.
//!   Decision: returns shared references to private `declaration` and `effective_member_declaration` without mutation or lock acquisition.
//!   Dependency: none.
//!   Outcome: returns `&IpcOperatorEscalationDeclaration` and `&OperatorEscalationMemberDeclaration`.
//!
//! Branches (`IOperatorEscalationPort::escalate_incident`):
//! - `BRANCH-ESCALATE-SLOT-FORM-REFUSED@v2`: Condition: pre-decode `accept_operator_escalation` over `self.effective_member_declaration`, `params.plan_params`, `OperatorEscalationFinalityMode::Resumable`, `EscalationFinalityOrderContext::StrictlyDownstream`, `EscalationStageRepetitionPolicy::KeyDeduplicatedOnly`, and `received_form` (`input.incident_alert.form_descriptor()` on `Fresh(input)` or `params.plan_params.expected_alert_form()` on `ResumeByKey`, with `upstream_descriptors: None`) returns `Err(_)`.
//!   Decision: refuses unaccepted member alert forms or plan-disagreeing slot descriptors ahead of payload decoding, clock reads, store custody, or IPC I/O, sealing `OperatorEscalationTypedFailure::ReceiptFormRefusal` (`expected_slot: IncidentAlert`, `received_form`, `member_identifier: Some(Ipc)`) via `OperatorEscalationError::new` and emitting the secret-free error outcome `tracing::warn!` event inside `IPC_ESCALATE_SPAN_NAME`.
//!   Dependency: `accept_operator_escalation` in [`operator_escalation_port::acceptance`], `OperatorEscalationAlertProduct::form_descriptor` and `OperatorEscalationPlanParams::expected_alert_form` in [`operator_escalation_port::declaration`], and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`OperatorEscalationDisposition::ValueRefusal`, `OperatorEscalationRefusalDetail::ReceiptFormRefusal`).
//! - `BRANCH-ESCALATE-FRESH-DECODE-OR-DIGEST-REFUSED`: Condition: `payload.envelope` is `OperatorEscalationInvocationEnvelope::Fresh(input)` passing slot-form acceptance, and `input.incident_alert.decode_receipt(OperatorEscalationAlertProductReceiptParams { accepted_form })` returns `Err(decode_error)` or `input.incident_alert.keyed_digest` / `InputFingerprint::try_new` over `self.digest_witness` returns `Err(_)` (lifting `IdempotencyPrimitiveError` via `OperatorEscalationDeclarationError::IdempotencyPrimitive`).
//!   Decision: emits setting-named `tracing::warn!` event `"max_operator_escalation_alert_encoded_bytes"` when `decode_error` is `ProductEncodingExceedsMaximum`, wraps `OperatorEscalationDeclarationError` unchanged in `IpcOperatorEscalationErrorCause::ProductCodec { phase: IpcEscalationCallPhase::PreDispatch, source }` via `IpcOperatorEscalationError::new`, `IpcOperatorEscalationError::into_typed_failure`, and `OperatorEscalationError::new` (preserving `idempotency_key: Some(payload.idempotency_key)`), and emits the error outcome `tracing::warn!` event ahead of clock, store, or IPC I/O.
//!   Dependency: `OperatorEscalationAlertProduct::decode_receipt` and `keyed_digest` in [`operator_escalation_port::declaration`], `InputFingerprint::try_new` in [`boundary_wrappers::idempotency_primitives`], `IpcOperatorEscalationError::new` and `into_typed_failure` in [`crate::error`], and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`ValueRefusal`, `MemberSource` downcastable to `IpcOperatorEscalationError` carrying `OperatorEscalationDeclarationError`).
//! - `BRANCH-ESCALATE-ALERT-FRAME-TOO-LARGE`: Condition: `Fresh(input)` passes receipt decode and keyed-digest fingerprinting, and checked `ESCALATION_IPC_FRAME_PREFIX_BYTES + wire_alert_bytes.len()` overflows or exceeds `self.declaration.settings().max_alert_frame_bytes()`.
//!   Decision: emits setting-named `tracing::warn!` event `"max_alert_frame_bytes"`, constructs `IpcOperatorEscalationErrorCause::AlertFrameTooLarge { encoded_bytes, max_frame_bytes }` (`PreDispatch`, `ValueRefusal`) carrying `escalated_capability` and `durable_job_state` from `alert_view.diagnostic()`, and emits the error outcome `tracing::warn!` event ahead of store custody or IPC transmission (`XA-04`, `RO-05`).
//!   Dependency: `usize::checked_add`, `IpcOperatorEscalationSettings::max_alert_frame_bytes` in [`crate::settings`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`ValueRefusal`, `MemberSource` downcastable to `IpcOperatorEscalationError` with `AlertFrameTooLarge`).
//! - `BRANCH-ESCALATE-PRE-DISPATCH-CLOCK-ERROR@v2`: Condition: intake checks pass and injected synchronous no-deadline `read_clock` (`ClockIdentifier::OsClock`, `ClockAuthorityScope::WallAndMonotonicReadOnly`, `WallClockSample`) returns `Err(clock_error)` (or `ClockTimestampProduct::decode_receipt` fails).
//!   Decision: preserves `clock_error` unchanged inside `IpcOperatorEscalationErrorCause::Clock { phase: IpcEscalationCallPhase::PreDispatch, operation, source: Box::new(clock_error) }`, converts into `OperatorEscalationError` (`DegradedDependencyKind::OsServiceManager`), and emits the error outcome `tracing::warn!` event ahead of store or IPC mutation (`RO-05`).
//!   Dependency: `read_clock` in [`clock_port::call`], `ClockRequestProduct::encode` and `ClockTimestampProduct::decode_receipt` in [`clock_port::declaration`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` preserving `ClockError` via `IpcOperatorEscalationError::clock_error`.
//! - `BRANCH-ESCALATE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED@v2`: Condition: pre-dispatch clock reads succeed, and local IPC connect (`UnixStream::connect` on Unix, `ClientOptions::open` on Windows, or cross-platform mismatched `EscalationSinkTransportKind`) fails with `std::io::Error` or elapses `settings.call_deadline()` ahead of store lease acquisition (dropping the `escalate_incident` future before store custody cancels cleanly without acquiring a lease or transmitting an IPC frame).
//!   Decision: confines `std::io::Error::kind()` via `IpcTransportFailureKind::from_io_error_kind` under `IpcTransportPhase::ConnectBeforeTransmit` (or emits `"call_deadline_millis"` on `CallDeadlineElapsed { phase: PreDispatch, deadline_millis }`), leaves zero store lease or sink side effect, and emits the secret-free error outcome `tracing::warn!` event (`XA-03`, `XA-04`, `RO-05`).
//!   Dependency: `IpcTransportFailureKind::from_io_error_kind` and `IpcOperatorEscalationError::new` in [`crate::error`] and `IpcOperatorEscalationSettings::sink_endpoint` and `call_deadline` in [`crate::settings`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`PreEffectFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError` with zero raw endpoint strings).
//! - `BRANCH-ESCALATE-STORE-REFUSAL-OR-ERROR`: Condition: pre-transmit connect succeeds, `store_stage_key` is resolved (`Execution(key)` directly or deterministic `SagaRun` child key via `StageIdempotencyKey::derive_child` with `SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL`), and `call_idempotency_store` (`AcquireStageLease` on `Fresh` or `ResumeStageByKey` on `ResumeByKey`) returns `Err(store_error)`.
//!   Decision: maps `IdempotencyStoreRefusalDetail::LiveLeaseConflict` to `OperatorEscalationTypedFailure::LiveLeaseConflict` (`PreEffectFailure`), maps `KeyPayloadMismatch` to `OperatorEscalationTypedFailure::KeyPayloadMismatch` (`ValueRefusal`), maps `ReplayedFailure(observed_record)` to `OperatorEscalationTypedFailure::ReplayedFailure { disposition: ValueRefusal, outcome, member_identifier: Some(Ipc) }` (data-only, zero stored errors), and preserves every other `IdempotencyStoreError` (including `RecordNotFound` on unknown `ResumeByKey` keys) unchanged inside `IpcOperatorEscalationErrorCause::IdempotencyStore { phase: IpcEscalationCallPhase::PreDispatch, source: Box::new(store_error) }`, emitting the error outcome `tracing::warn!` event (`XA-03`, `XA-04`, `RO-05`).
//!   Dependency: `StageIdempotencyKey::into_narrowing` and `derive_child` in [`boundary_wrappers::idempotency_primitives`], `call_idempotency_store` in [`idempotency_store_port::call`], `IdempotencyStoreError::refusal_detail` in [`idempotency_store_port::error`], `IpcOperatorEscalationError::new` in [`crate::error`], and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` carrying the family-level refusal detail or preserved `IdempotencyStoreError` inside `MemberSource`.
//! - `BRANCH-ESCALATE-SETTLED-REPLAY-SUCCESS@v2`: Condition: `call_idempotency_store` (`AcquireStageLease` or `ResumeStageByKey`) returns `SettledStageReplay` whose `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` (`0_u16`) `OutputSlotCustodyMode::PublicMultiUse` `193`-byte `V1` receipt decodes cleanly via `OperatorEscalationReceiptProduct::try_new` and `decode_receipt` and matches `params.plan_params.expected_receipt_form()`.
//!   Decision: rebuilds `OperatorEscalationReceiptView` with `record_disposition: EscalationRecordDisposition::DeduplicatedReplay`, seals `OperatorEscalationReceiptProduct::try_new`, evicts any stale pending-alert cache entry under the single mutex dropped before return, emits the secret-free completion `tracing::info!` event, and closes the unused local IPC connection without transmitting a duplicate frame (`XA-03`, `RO-05`).
//!   Dependency: `call_idempotency_store` in [`idempotency_store_port::call`] and `OperatorEscalationReceiptProduct::try_new` and `decode_receipt` in [`operator_escalation_port::declaration`].
//!   Outcome: returns `Ok(OperatorEscalationOutput { acknowledgement_receipt })` (`EscalationRecordDisposition::DeduplicatedReplay`).
//! - `BRANCH-ESCALATE-SETTLED-REPLAY-CORRUPT-OR-FORM-MISMATCH`: Condition: `call_idempotency_store` returns `SettledStageReplay` that lacks slot `0_u16`, uses a non-`PublicMultiUse` custody mode, carries an empty payload, fails `193`-byte `V1` canonical receipt decoding, or carries a settled receipt form disagreeing with `params.plan_params.expected_receipt_form()` on `ResumeByKey`.
//!   Decision: maps form disagreement on `ResumeByKey` to `OperatorEscalationTypedFailure::ReceiptFormRefusal` (`ValueRefusal`), maps slot/custody/empty corruption to `IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt { fault_kind }` (`SettledPostEffectFailure`, `ReplayVerification`), maps canonical decode errors to `IpcOperatorEscalationErrorCause::ProductCodec { phase: ReplayVerification, source }` (`SettledPostEffectFailure`), and emits the error outcome `tracing::warn!` event (`XA-04`, `RO-05`).
//!   Dependency: `IpcOperatorEscalationError::new` in [`crate::error`] and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`ValueRefusal` on plan-form disagreement or `SettledPostEffectFailure` on corrupt settled store records).
//! - `BRANCH-ESCALATE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL@v3`: Condition: `AcquireStageLease` grants `active_fencing_token` (emitting `"timing_policy.lease_duration_millis"` when `previous_lapsed_token.is_some()`) or `ResumeStageByKey` reclaims a lapsed lease (emitting `"timing_policy.lease_duration_millis"`), `Fresh` alert metadata is cached under the single mutex dropped before `.await`, and active local IPC frame write or response read fails with `std::io::Error` or elapses `settings.call_deadline()` (dropping the `escalate_incident` future in flight is cancel-safe: no lock guard is held across `.await` and the unsettled store lease lapses cleanly for key-only reconciliation).
//!   Decision: confines `std::io::Error::kind()` into `IpcOperatorEscalationErrorCause::Transport { phase: IpcTransportPhase::ActiveFrameExchange, failure_kind }` (or emits `"call_deadline_millis"` on `CallDeadlineElapsed { phase: InFlightDispatch, deadline_millis }`), leaves the active store lease unsettled in `idempotency-store-port/call` so it lapses to key-only reconciliation, and emits the error outcome `tracing::warn!` event (`XA-03`, `XA-04`).
//!   Dependency: `IpcTransportFailureKind::from_io_error_kind` and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`AmbiguousInFlightFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-ESCALATE-RECEIPT-FRAME-TOO-LARGE-OR-CODEC-MISMATCH`: Condition: during active local IPC response exchange, the sink returns an unsupported wire version or status tag, announces a `4`-byte receipt length prefix whose `ESCALATION_IPC_FRAME_PREFIX_BYTES + receipt_len` exceeds `settings.max_receipt_frame_bytes()` (checked ahead of payload buffer allocation), returns malformed `193`-byte `V1` receipt bytes failing `OperatorEscalationReceiptProduct::try_new` / `decode_receipt`, or returns a receipt disagreeing on `FormDescriptor`, `IdempotencyKey`, `FencingToken`, or `AlertFingerprint`.
//!   Decision: emits `"max_receipt_frame_bytes"` on oversized prefix announcements and maps each violation into `ReceiptFrameTooLarge`, `ProductCodec { phase: InFlightDispatch, source }`, or `ReceiptIdentityMismatch { mismatch_kind, expected_form }` (`AmbiguousInFlightFailure`), leaving the lease unsettled for reconciliation and emitting the error outcome `tracing::warn!` event (`XA-04`, `RO-05`).
//!   Dependency: `OperatorEscalationReceiptProduct::try_new` and `decode_receipt` in [`operator_escalation_port::declaration`] and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`AmbiguousInFlightFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-ESCALATE-RESUME-ABSENT-SINK-WITHOUT-CACHED-ALERT@v2`: Condition: `ResumeByKey` reclaims a lapsed lease (`StageResumeDecision::ReclaimedInFlight`), sends `ReconcileProbe` to the local IPC sink, receives `AbsentOnProbe`, and the bounded in-process pending-alert cache holds no entry for `store_stage_key` (for example after a process restart without passing `Fresh(alert)` or `reconcile_incident(retry_alert: Some(_))`).
//!   Decision: maps the absent alert payload to `IpcOperatorEscalationErrorCause::ProductCodec { phase: IpcEscalationCallPhase::InFlightDispatch, source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding) }` (`AmbiguousInFlightFailure`), leaving the reclaimed lease for `reconcile_incident` with `retry_alert: Some(alert)`, and emits the error outcome `tracing::warn!` event (`XA-03`, `XA-04`).
//!   Dependency: `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`AmbiguousInFlightFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-ESCALATE-SINK-POLICY-OR-KEY-PAYLOAD-MISMATCH`: Condition: local IPC sink replies with `SinkPolicyRejected` or `KeyPayloadMismatch`.
//!   Decision: evicts any pending-alert cache entry for `store_stage_key`, seals `IpcOperatorEscalationErrorCause::SinkPolicyRejected` (`ValueRefusal`, `PreDispatch`) or `OperatorEscalationTypedFailure::KeyPayloadMismatch` (`ValueRefusal`), and emits the error outcome `tracing::warn!` event (`XA-04`, `RO-05`).
//!   Dependency: `IpcOperatorEscalationError::new` in [`crate::error`] and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`ValueRefusal`).
//! - `BRANCH-ESCALATE-OBSERVED-REJECTION-SETTLED@v2`: Condition: local IPC sink replies with `ObservedRejectionSettled` carrying valid `ObservedSettlementFactKind` (`ObservedSettlementFactKind::from_tag`) and observation timestamp (or `ReplayedObservedRejection` on a `ResumeByKey` probe).
//!   Decision: samples wall-clock time via synchronous no-deadline `read_clock`, constructs additive-versioned data-only `ObservedServiceSettlement` and `SettlementOutcomeEnvelope` (zero stored errors or error codes), commits `SettleStageOutcome` via `call_idempotency_store` under `active_fencing_token` (elevating clock or store failures to `AmbiguousInFlightFailure`), evicts any pending-alert cache entry, and returns `IpcOperatorEscalationErrorCause::ObservedRejectionSettled { fact_kind }` (`SettledPostEffectFailure`, `PostSettlement`) on new settlement or `OperatorEscalationTypedFailure::ReplayedFailure { disposition: ValueRefusal, outcome, member_identifier: Some(Ipc) }` on replayed sink observation, emitting the error outcome `tracing::warn!` event (`XA-03`, `XA-04`, `RO-05`).
//!   Dependency: `ObservedSettlementFactKind::from_tag`, `ObservedServiceSettlement::try_new`, and `SettlementOutcomeEnvelope::try_new` in [`boundary_wrappers::idempotency_primitives`], `read_clock` in [`clock_port::call`], `call_idempotency_store` in [`idempotency_store_port::call`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`SettledPostEffectFailure` on newly settled rejection, `ValueRefusal` with `ReplayedFailure` on replayed sink observation, or `AmbiguousInFlightFailure` if durable settlement failed).
//! - `BRANCH-ESCALATE-OUTCOME-SETTLEMENT-ERROR@v2`: Condition: local IPC sink replies with a verified `ReceiptRecorded` or `PostSettlementNotificationFailed` receipt, and post-ack synchronous no-deadline `read_clock` (`WallClockSample`) or `call_idempotency_store` (`SettleStageOutcome` writing the `193`-byte `V1` receipt at `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX`) returns `Err(_)`.
//!   Decision: preserves the inner `ClockError` or `IdempotencyStoreError` unchanged under `IpcEscalationCallPhase::OutcomeSettlement` (`AmbiguousInFlightFailure`) so subsequent reconciliation observes the already-committed sink receipt without duplicating the incident, and emits the error outcome `tracing::warn!` event (`XA-03`, `XA-04`).
//!   Dependency: `read_clock` in [`clock_port::call`], `call_idempotency_store` in [`idempotency_store_port::call`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`AmbiguousInFlightFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-ESCALATE-COMMIT-SUCCESS-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2`: Condition: local IPC sink returns a verified `ReceiptRecorded` or `PostSettlementNotificationFailed` receipt (including after `ResumeByKey` either probes an already-committed sink receipt or re-dispatches from the bounded in-process pending-alert cache) and `call_idempotency_store(SettleStageOutcome)` commits the `193`-byte `V1` receipt durably.
//!   Decision: evicts `store_stage_key` from the bounded pending-alert cache and returns `Ok(OperatorEscalationOutput { acknowledgement_receipt })` (emitting `tracing::info!` with zero duration or timer fields) on `ReceiptRecorded` or returns `Err(OperatorEscalationError)` carrying `IpcOperatorEscalationErrorCause::NotificationDeliveryFailed` (`SettledPostEffectFailure`, `PostSettlement`, emitting `tracing::warn!`) on `PostSettlementNotificationFailed` while durable store settlement guarantees subsequent retries observe `DeduplicatedReplay` (`XA-03`, `XA-04`, `RO-05`).
//!   Dependency: `read_clock` in [`clock_port::call`], `call_idempotency_store` in [`idempotency_store_port::call`], `OperatorEscalationReceiptProduct::try_new` in [`operator_escalation_port::declaration`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Ok(OperatorEscalationOutput)` (`NewlyRecorded` or `DeduplicatedReplay`) on `ReceiptRecorded`, or `Err(OperatorEscalationError)` (`SettledPostEffectFailure`, `NotificationDeliveryFailed`) on `PostSettlementNotificationFailed`.
//!
//! Branches (`IOperatorEscalationPort::reconcile_incident`):
//! - `BRANCH-RECONCILE-SLOT-FORM-REFUSED@v2`: Condition: pre-decode `accept_operator_escalation` over `self.effective_member_declaration`, `params.plan_params`, `OperatorEscalationFinalityMode::Resumable`, `EscalationFinalityOrderContext::StrictlyDownstream`, `EscalationStageRepetitionPolicy::KeyDeduplicatedOnly`, and `received_form` (`payload.retry_alert.as_ref().map_or(params.plan_params.expected_alert_form(), OperatorEscalationAlertProduct::form_descriptor)`, with `upstream_descriptors: None`) returns `Err(_)`.
//!   Decision: refuses unaccepted member alert forms or plan-disagreeing retry-alert descriptors ahead of payload decoding, clock reads, or IPC I/O, sealing `OperatorEscalationTypedFailure::ReceiptFormRefusal` (`expected_slot: IncidentAlert`, `received_form`, `member_identifier: Some(Ipc)`) via `OperatorEscalationError::new` and emitting the error outcome `tracing::warn!` event inside `IPC_RECONCILE_SPAN_NAME`.
//!   Dependency: `accept_operator_escalation` in [`operator_escalation_port::acceptance`], `OperatorEscalationAlertProduct::form_descriptor` and `OperatorEscalationPlanParams::expected_alert_form` in [`operator_escalation_port::declaration`], and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`OperatorEscalationDisposition::ValueRefusal`, `OperatorEscalationRefusalDetail::ReceiptFormRefusal`).
//! - `BRANCH-RECONCILE-RETRY-ALERT-DECODE-SCOPE-OR-FRAME-REFUSED`: Condition: `payload.retry_alert` is `Some(alert_product)` passing slot-form acceptance, and `alert_product.decode_receipt(OperatorEscalationAlertProductReceiptParams { accepted_form })` returns `Err(decode_error)`, `!emitted_receipt_form.incident_kind().admits_idempotency_scope(payload.idempotency_key.scope_kind())`, or checked `ESCALATION_IPC_FRAME_PREFIX_BYTES + wire_alert_bytes.len()` overflows or exceeds `self.declaration.settings().max_alert_frame_bytes()`.
//!   Decision: emits `"max_operator_escalation_alert_encoded_bytes"` on `ProductEncodingExceedsMaximum` or `"max_alert_frame_bytes"` on outbound frame ceiling breach, wraps `decode_error` (or `OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident`) under `IpcOperatorEscalationErrorCause::ProductCodec { phase: PreDispatch, source }` or `AlertFrameTooLarge` (`ValueRefusal`), and emits the error outcome `tracing::warn!` event ahead of clock or IPC I/O (`XA-04`, `RO-05`).
//!   Dependency: `OperatorEscalationAlertProduct::decode_receipt` and `OperatorEscalationIncidentKind::admits_idempotency_scope` in [`operator_escalation_port::declaration`], `IpcOperatorEscalationSettings::max_alert_frame_bytes` in [`crate::settings`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`ValueRefusal`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-RECONCILE-CLOCK-ERROR@v2`: Condition: intake checks pass and injected synchronous no-deadline `read_clock` (`ClockIdentifier::OsClock`, `ClockAuthorityScope::WallAndMonotonicReadOnly`, `WallClockSample`) returns `Err(clock_error)` (or `ClockTimestampProduct::decode_receipt` fails).
//!   Decision: preserves `clock_error` unchanged inside `IpcOperatorEscalationErrorCause::Clock { phase: IpcEscalationCallPhase::PreDispatch, operation, source: Box::new(clock_error) }`, converts into `OperatorEscalationError` (`DegradedDependencyKind::OsServiceManager`), and emits the error outcome `tracing::warn!` event ahead of local IPC I/O (`RO-05`).
//!   Dependency: `read_clock` in [`clock_port::call`], `ClockRequestProduct::encode` and `ClockTimestampProduct::decode_receipt` in [`clock_port::declaration`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` preserving `ClockError` via `IpcOperatorEscalationError::clock_error`.
//! - `BRANCH-RECONCILE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED@v2`: Condition: clock sampling succeeds and local IPC connect fails with `std::io::Error`, encounters a cross-platform `EscalationSinkTransportKind` mismatch, or elapses `settings.call_deadline()` before transmitting the request header (dropping the `reconcile_incident` future before transmit is cancel-safe and leaves sink state unchanged).
//!   Decision: confines OS I/O errors under `IpcTransportPhase::ConnectBeforeTransmit` (`IpcTransportFailureKind::from_io_error_kind`) or emits `"call_deadline_millis"` on `CallDeadlineElapsed { phase: PreDispatch, deadline_millis }` (`PreEffectFailure`), without altering sink state or emitting raw endpoint strings (`XA-03`, `XA-04`).
//!   Dependency: `IpcTransportFailureKind::from_io_error_kind` and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`PreEffectFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-RECONCILE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL@v2`: Condition: local IPC connect succeeds and writing `ReconcileProbe` (`retry_alert: None`) or `ReconcileRetry` (`retry_alert: Some(_)`) carrying `payload.idempotency_key`, `payload.fencing_token`, `payload.expected_alert_fingerprint`, and clock-sampled `dispatched_at_unix_millis`, or reading the sink response, fails with `std::io::Error` or elapses `settings.call_deadline()` (dropping the `reconcile_incident` future in flight is cancel-safe: no lock guard is held across `.await` and subsequent fenced reconciliation re-probes safely).
//!   Decision: confines active-exchange faults under `IpcTransportPhase::ActiveFrameExchange` (`AmbiguousInFlightFailure`) or emits `"call_deadline_millis"` on `CallDeadlineElapsed { phase: InFlightDispatch, deadline_millis }`, and emits the error outcome `tracing::warn!` event (`XA-03`, `XA-04`).
//!   Dependency: `IpcTransportFailureKind::from_io_error_kind` and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`AmbiguousInFlightFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-RECONCILE-RECEIPT-FRAME-TOO-LARGE-OR-CODEC-MISMATCH`: Condition: sink response carries an unsupported wire version or status tag, returns `AbsentOnProbe` when `payload.retry_alert.is_some()`, announces a receipt frame prefix exceeding `settings.max_receipt_frame_bytes()` ahead of buffer allocation, returns malformed `193`-byte `V1` receipt bytes, returns `SupersededReconcileToken` with `active_token <= payload.fencing_token`, or returns a receipt disagreeing on `FormDescriptor`, `IdempotencyKey`, `AlertFingerprint`, or `FencingToken` (`receipt_view.fencing_token != payload.fencing_token` on `NewlyRecorded`, `NewlyRecorded` when `payload.retry_alert.is_none()`, or `receipt_view.fencing_token > payload.fencing_token` on `DeduplicatedReplay`).
//!   Decision: emits `"max_receipt_frame_bytes"` on oversized prefix announcements and maps each violation to `ReceiptFrameTooLarge`, `ProductCodec { phase: InFlightDispatch, source }`, or `ReceiptIdentityMismatch { mismatch_kind, expected_form }` (`AmbiguousInFlightFailure`), emitting the error outcome `tracing::warn!` event (`XA-04`, `RO-05`).
//!   Dependency: `OperatorEscalationReceiptProduct::try_new` and `decode_receipt` in [`operator_escalation_port::declaration`], `FencingToken::try_new` in [`boundary_wrappers::idempotency_primitives`], and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`AmbiguousInFlightFailure`, `MemberSource` downcastable to `IpcOperatorEscalationError`).
//! - `BRANCH-RECONCILE-SUPERSEDED-TOKEN-POLICY-OR-KEY-PAYLOAD-MISMATCH`: Condition: local IPC sink replies with `SupersededReconcileToken` carrying `active_token > payload.fencing_token`, `SinkPolicyRejected`, or `KeyPayloadMismatch`.
//!   Decision: maps `SupersededReconcileToken` to `IpcOperatorEscalationErrorCause::SupersededReconcileToken { presented_token: payload.fencing_token, active_token }` (`PreEffectFailure`), `SinkPolicyRejected` to `IpcOperatorEscalationErrorCause::SinkPolicyRejected` (`ValueRefusal`), and `KeyPayloadMismatch` to `OperatorEscalationTypedFailure::KeyPayloadMismatch` (`ValueRefusal`), emitting the error outcome `tracing::warn!` event (`XA-03`, `XA-04`, `RO-05`).
//!   Dependency: `FencingToken::try_new` in [`boundary_wrappers::idempotency_primitives`], `IpcOperatorEscalationError::new` in [`crate::error`], and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`PreEffectFailure` on superseded token, or `ValueRefusal` on sink policy rejection or key-payload mismatch).
//! - `BRANCH-RECONCILE-OBSERVED-OR-REPLAYED-REJECTION`: Condition: local IPC sink replies with `ObservedRejectionSettled` or `ReplayedObservedRejection` carrying valid `ObservedSettlementFactKind` (`ObservedSettlementFactKind::from_tag`) and timestamp.
//!   Decision: maps `ObservedRejectionSettled` to `IpcOperatorEscalationErrorCause::ObservedRejectionSettled { fact_kind }` (`SettledPostEffectFailure`, `PostSettlement`), and maps `ReplayedObservedRejection` to `OperatorEscalationTypedFailure::ReplayedFailure { disposition: ValueRefusal, outcome, member_identifier: Some(Ipc) }` over a validated data-only `ObservedSettlementOutcome` (`V1`, zero stored errors), emitting the error outcome `tracing::warn!` event (`XA-04`, `RO-05`).
//!   Dependency: `ObservedSettlementFactKind::from_tag`, `ObservedServiceSettlement::try_new`, and `ObservedSettlementOutcome::try_new` in [`boundary_wrappers::idempotency_primitives`], `IpcOperatorEscalationError::new` in [`crate::error`], and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Err(OperatorEscalationError)` (`SettledPostEffectFailure` on newly settled rejection, or `ValueRefusal` with `ReplayedFailure` on replayed sink rejection).
//! - `BRANCH-RECONCILE-ABSENT-PROBE-NONE@v2`: Condition: `payload.retry_alert` is `None` and local IPC sink replies with `AbsentOnProbe`.
//!   Decision: emits the secret-free completion `tracing::info!` event (zero duration or timer fields) and reports absent external sink state without writing any incident (`XA-03`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ReconcileIncidentOutput { recorded_receipt: None })`.
//! - `BRANCH-RECONCILE-RECEIPT-RETURNED-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2`: Condition: local IPC sink returns a verified `ReceiptRecorded` or `PostSettlementNotificationFailed` receipt matching `params.plan_params.expected_receipt_form()`, `payload.idempotency_key`, `payload.expected_alert_fingerprint`, and `payload.fencing_token` rules.
//!   Decision: returns `Ok(ReconcileIncidentOutput { recorded_receipt: Some(receipt_product) })` (emitting `tracing::info!` with zero duration or timer fields) on `ReceiptRecorded` (`NewlyRecorded` on fenced retry delivery or `DeduplicatedReplay` on existing sink record) or returns `Err(OperatorEscalationError)` carrying `IpcOperatorEscalationErrorCause::NotificationDeliveryFailed` (`SettledPostEffectFailure`, `PostSettlement`, emitting `tracing::warn!`) on `PostSettlementNotificationFailed` (`XA-03`, `XA-04`, `RO-05`).
//!   Dependency: `OperatorEscalationReceiptProduct::try_new` in [`operator_escalation_port::declaration`] and `IpcOperatorEscalationError::new` in [`crate::error`].
//!   Outcome: returns `Ok(ReconcileIncidentOutput { recorded_receipt: Some(receipt_product) })` or `Err(OperatorEscalationError)` (`SettledPostEffectFailure`, `NotificationDeliveryFailed`).
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `IpcOperatorEscalationAdapterSubjectFactory` and `IpcOperatorEscalationAdapterFaultController`):
//! - `BRANCH-SUBJECT-FACTORY-PREPARE-INVALID-TIMESTAMP-OR-OVERRIDE`: Condition: `IOperatorEscalationPortContractSubjectFactory::prepare_port_contract_subject` receives `params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`), `params.initial_unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` from [`clock_port::declaration`], or `params.declaration_override` fails `IpcOperatorEscalationAdapter::try_new` monotonic narrowing validation.
//!   Decision: refuses invalid preparation parameters ahead of spawning a local IPC sink server, wrapping the setup error inside `OperatorEscalationError::new` (`ValueRefusal`, `MemberSource`).
//!   Dependency: `IpcOperatorEscalationAdapter::try_new` and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: resolves to `Err(OperatorEscalationError)` (`ValueRefusal`).
//! - `BRANCH-SUBJECT-FACTORY-PREPARE-VALID`: Condition: `params.initial_unix_millis` lies within `MIN_ISSUED_AT_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS` and optional `params.declaration_override` passes monotonic `OperatorEscalationIdentifier::Ipc` validation.
//!   Decision: binds a fresh isolated ephemeral local OS IPC escalation sink server (Unix domain socket on Unix or unique local Windows named pipe on Windows), instantiates isolated `ClockPortSubstitute` (`ClockAuthorityScope::WallAndMonotonicReadOnly`, `params.initial_unix_millis`) and `IdempotencyStorePortSubstitute` (`IdempotencyStoreIdentifier::Redb`, `params.initial_unix_millis`), constructs a real `IpcOperatorEscalationAdapter` via `IpcOperatorEscalationAdapter::try_new`, and pairs it with `Some(Arc::new(IpcOperatorEscalationAdapterFaultController))` owning the sink server lifecycle and synchronized virtual clocks.
//!   Dependency: `IpcOperatorEscalationAdapter::try_new`, `IpcOperatorEscalationDeclaration::try_new` in [`crate::declaration`], `ClockPortSubstitute::try_new`, and `IdempotencyStorePortSubstitute::try_new`.
//!   Outcome: resolves to `Ok(PreparedEscalationPortContractSubject)`.
//! - `BRANCH-FAULT-CONTROLLER-TRANSITION-STATE`: Condition: `IOperatorEscalationPortContractController::transition_subject_state` is called with any closed `OperatorEscalationSubstituteState` variant.
//!   Decision: updates the deterministic local IPC sink fixture's active response mode under its single state mutex dropped before return (closing/pausing listener acceptance on `ChannelUnavailableBeforeEffect`, resuming acceptance and emitting `SinkPolicyRejected`, mid-exchange disconnect, post-commit disconnect, `PostSettlementNotificationFailed`, `ObservedRejectionSettled`, or `ReceiptRecorded` across the remaining six states).
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `Ok(EscalationSubstituteStateTransitioned { previous_state, active_state: params.target_state })`.
//! - `BRANCH-FAULT-CONTROLLER-ADVANCE-CLOCK`: Condition: `IOperatorEscalationPortContractController::advance_subject_clock` is called with `params.delta_millis`.
//!   Decision: validates `u64::checked_add` and `<= MAX_REPRESENTABLE_CLOCK_MILLIS` (across both wall-clock and monotonic readings) ahead of mutating any clock, then advances `ClockPortSubstitute`, `IdempotencyStorePortSubstitute`, and the local IPC sink fixture's virtual clock in lockstep by `params.delta_millis` with zero wall-clock sleeps, returning `Err(Box<OperatorEscalationError>)` (`PreEffectFailure`) without partial advancement on overflow or representable-clock ceiling breach.
//!   Dependency: `u64::checked_add`, `ClockPortSubstitute::advance_clock`, `IdempotencyStorePortSubstitute::advance_virtual_clock`, and `OperatorEscalationError::new` in [`operator_escalation_port::error`].
//!   Outcome: returns `Ok(updated_unix_millis)` or `Err(Box<OperatorEscalationError>)` (`PreEffectFailure`).

mod escalate;
mod escalate_response;
mod escalate_store;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_sink;
#[cfg(test)]
mod mock_sink_faults;
#[cfg(any(test, feature = "test-support"))]
mod mock_sink_protocol;
mod receipt_slot;
mod reconcile;
mod setup;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cancel_safety;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_escalate;
#[cfg(test)]
mod test_escalate_faults;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_reconcile;
#[cfg(test)]
mod test_reconcile_faults;
#[cfg(test)]
mod test_setup;
mod transport;
mod wire;

pub use interface::{
    ESCALATION_IPC_FRAME_PREFIX_BYTES, IPC_ESCALATE_SPAN_NAME, IPC_ESCALATION_WIRE_VERSION_V1,
    IPC_RECONCILE_SPAN_NAME, IPC_REQUEST_HEADER_PAYLOAD_BYTES, IPC_RESPONSE_STATUS_PAYLOAD_BYTES,
    IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterConstructorParams,
    IpcOperatorEscalationAdapterReturn, IpcOperatorEscalationAdapterSetupError,
    MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES, SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    IpcOperatorEscalationAdapterConstructorParamsOverrides,
    IpcOperatorEscalationAdapterFaultController, IpcOperatorEscalationAdapterSubjectFactory,
    build_ipc_operator_escalation_adapter,
    build_ipc_operator_escalation_adapter_constructor_params,
};

use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use operator_escalation_port::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, ReconcileIncidentFuture, ReconcileIncidentParams,
    ReconcileIncidentPayload,
};
use tracing::Instrument;

impl IOperatorEscalationPort for IpcOperatorEscalationAdapter {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        let span = tracing::info_span!(
            IPC_ESCALATE_SPAN_NAME,
            run_key_scope = payload.idempotency_key.scope_kind().name(),
            run_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
            stage_id = params.plan_params.expected_alert_form().name(),
            member_id = OperatorEscalationIdentifier::Ipc.name(),
        );
        Box::pin(
            async move {
                escalate::execute_escalate_incident(self, params, payload)
                    .await
                    .map_err(|err| *err)
            }
            .instrument(span),
        )
    }

    fn reconcile_incident<'a>(
        &'a self,
        params: ReconcileIncidentParams,
        payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        let span = tracing::info_span!(
            IPC_RECONCILE_SPAN_NAME,
            run_key_scope = payload.idempotency_key.scope_kind().name(),
            run_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
            stage_id = params.plan_params.expected_alert_form().name(),
            member_id = OperatorEscalationIdentifier::Ipc.name(),
        );
        Box::pin(
            async move {
                reconcile::execute_reconcile_incident(self, params, payload)
                    .await
                    .map_err(|err| *err)
            }
            .instrument(span),
        )
    }
}
