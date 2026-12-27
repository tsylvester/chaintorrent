//! `Send`-future `ISeedHostPort` process-boundary adapter for `SeedHostIdentifier::Owned` over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`clock_port::call`], [`filesystem_port::call`], [`idempotency_store_port::call`], [`hashing_port::call`], [`storage_port::call`], [`transport_port::call`], and `seed-host-port`.
//!
//! Cross-references:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`canonical_codec::field_frame`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::piece_geometry`]
//! - [`protocol_products::merkle_commitment`]
//! - [`protocol_products::swarm_locators`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//! - [`clock_port::port`]
//! - [`clock_port::call`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//! - [`filesystem_port::call`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`idempotency_store_port::port`]
//! - [`idempotency_store_port::call`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`hashing_port::port`]
//! - [`hashing_port::call`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`storage_port::port`]
//! - [`storage_port::call`]
//! - [`transport_port::declaration`]
//! - [`transport_port::error`]
//! - [`transport_port::port`]
//! - [`transport_port::call`]
//! - [`seed_host_port::declaration`]
//! - [`seed_host_port::error`]
//! - [`seed_host_port::port`]
//! - [`seed_host_port::acceptance`]
//! - [`seed_host_port::call`]
//! - [`seed_host_port::reconcile`]
//! - `telemetry-capture/capture` (`#[cfg(test)]` / `test-support` only)
//!
//! This adapter folder sits at the top of `adapter-seed-host-owned` above [`crate::settings`], [`crate::declaration`], and [`crate::error`] with zero sibling concrete or adapter production dependencies, zero direct OS filesystem, wall-clock, or socket calls, and zero leaked `redb` or `librqbit` vendor types on its public surface.
//! It implements `ISeedHostPort` from [`seed_host_port::port`] for `SeedHostIdentifier::Owned`, owning `bytes64`-root-keyed session-independent local ciphertext and per-live-parameter-set header-sidecar storage (`SW-03@v2`), strict `CiphertextStore` isolation from `PlaintextCas` with non-evictable `Obligated` retention and deterministic `EvictVoluntaryLru` / `RefuseOverQuota` budgeting (`SW-05@v2`, `PR-05`), verified archive visibility (`SW-07`), and UTC schedule-window and battery/metered pause gating (`ST-06`).
//! It persists `FieldFrame`-encoded `CiphertextIndex` rows with lease-fenced `StageLeasesAndOutcomes` custody and zero persisted errors (`XA-03@v2`), preserves inner-port errors unchanged with actionable recovery guidance (`XA-04@v4`), enforces split `clock-port/call` direct no-deadline time reads versus separate deadlined retry waits (`XA-10@v3`), and reports secret-free direct `tracing` spans and structured events with zero measured durations (`RO-04`, `RO-05@v2`).
//!
//! Requirements:
//! - `SW-03@v2`
//! - `SW-05@v2`
//! - `SW-07`
//! - `ST-06`
//! - `PR-05`
//! - `XA-03@v2`
//! - `XA-04@v4`
//! - `XA-10@v3`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (zero production `Default` derives, zero `unsafe`, zero `HashMap`/`HashSet`, zero `Arc`/`Rc` on errors or `SecretWrapper`/`SingleUseWrapper`, zero `std::time::Instant`/`.elapsed()`/duration fields, and zero lock guards or borrowed cells held across `.await`):
//! - Telemetry, idempotency-slot, and domain-separation constants (`interface.rs`):
//!   - `OWNED_SEED_HOST_TELEMETRY_TARGET` (`"adapter_seed_host_owned::adapter"`), `OWNED_SEED_HOST_INVOKE_SPAN_NAME` (`"owned_seed_host_invoke"`), and `OWNED_SEED_HOST_INNER_CALL_SPAN_NAME` (`"owned_seed_host_inner_port_call"`) naming the exact `tracing` target and span names asserted in `#[cfg(test)]` through `telemetry-capture/capture` (`RO-04`, `RO-05@v2`).
//!   - `OWNED_SEED_HOST_DEFAULT_STORE_NAMESPACE` (`"adapter_seed_host_owned.custody"`), `OWNED_SEED_HOST_OUTCOME_SLOT_INDEX` (`0_u16`, single public multi-use `OutputSlotCustodyMode::PublicMultiUse` slot matching [`seed_host_port::reconcile`]), `OWNED_SEED_HOST_TICKET_SLOT_INDEX` (`0_u16`), and `OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION` (`b"chaintorrent.adapter-seed-host-owned.fingerprint-key.v1"`, within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`]).
//! - Pure schedule-window and power/network pause gate (`ST-06`, four-slot signature with zero production `Default` derives):
//!   - `OwnedHostEnvironmentState { pub on_battery: bool, pub metered_network: bool }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), supplied explicitly by the composition root or daemon shell so the adapter never performs ambient OS power or network-interface polling.
//!   - `EvaluateScheduleAndPowerGateDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, fieldless because schedule/power gating is pure).
//!   - `EvaluateScheduleAndPowerGateParams<'a> { pub schedule_windows: &'a [SeedingScheduleWindow], pub pause_on_battery: bool, pub pause_on_metered_connection: bool }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) over `SeedingScheduleWindow` from [`crate::settings`].
//!   - `EvaluateScheduleAndPowerGatePayload { pub utc_day: ScheduleDayOfWeek, pub utc_minute_of_day: u16, pub environment: OwnedHostEnvironmentState }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over `ScheduleDayOfWeek` from [`crate::settings`].
//!   - `EvaluateScheduleAndPowerGateReturn = Result<(), OwnedPauseReason>` (over `OwnedPauseReason` from [`crate::error`]) and `EvaluateScheduleAndPowerGateFn = for<'a> fn(&EvaluateScheduleAndPowerGateDeps, EvaluateScheduleAndPowerGateParams<'a>, EvaluateScheduleAndPowerGatePayload) -> EvaluateScheduleAndPowerGateReturn`.
//!   - `pub fn evaluate_schedule_and_power_gate(deps: &EvaluateScheduleAndPowerGateDeps, params: EvaluateScheduleAndPowerGateParams<'_>, payload: EvaluateScheduleAndPowerGatePayload) -> EvaluateScheduleAndPowerGateReturn`.
//! - Named collaborator handle aliases and injected inner-family dependency bundle (`interface.rs`, zero production `Default` derives):
//!   - `SharedClockCallDeps = std::sync::Arc<CallClockDeps>` (from [`clock_port::call`]) and `SharedFilesystemPort = std::sync::Arc<dyn IFilesystemPort>` (from [`filesystem_port::port`]), used strictly for injected collaborator handles and never for errors, `SecretWrapper`, or `SingleUseWrapper`.
//!     Rationale: `CallClockDeps` uniquely owns `Box<dyn IClockPort>` and `CallFilesystemDeps<'port>` borrows `&'port FilesystemDeclaration` and `&'port dyn IFilesystemPort`; wrapping `CallClockDeps` in `SharedClockCallDeps` and pairing `OwnedFilesystemCollaborator` keeps `OwnedSeedHostInnerDeps` `Clone + Send + Sync + 'static` so `construct_owned_seed_host_adapter` borrows `&deps` cleanly and constructs short-lived `CallFilesystemDeps<'_>` per call with zero borrows spanning `.await`.
//!   - `OwnedFilesystemCollaborator { pub identifier: FilesystemIdentifier, pub declaration: FilesystemDeclaration, pub port: SharedFilesystemPort }` (`Clone`, metadata-only `Debug`, `Send + Sync + 'static`) over [`filesystem_port::declaration`] and [`filesystem_port::port`].
//!   - `OwnedSeedHostInnerDeps` (`Clone`, metadata-only `Debug`, `Send + Sync + 'static`): holds `pub clock_identifier: ClockIdentifier` ([`clock_port::declaration`]), `pub clock_deps: SharedClockCallDeps` ([`clock_port::call`]), `pub filesystem: OwnedFilesystemCollaborator`, `pub storage_deps: StorageCallDeps` ([`storage_port::call`]), `pub transport_deps: TransportCallDeps` ([`transport_port::call`]), `pub hashing_deps: HashingCallDeps` ([`hashing_port::call`]), and `pub idempotency_store_deps: IdempotencyStoreCallDeps` ([`idempotency_store_port::call`]).
//!   - `OwnedSeedHostAdapterConstructorParams` (`!Clone`, form-descriptor-only `Debug`, `Send + Sync + 'static`): holds `pub settings: OwnedSeedHostSettings` ([`crate::settings`]), `pub inner_deps: OwnedSeedHostInnerDeps`, `pub digest_secret: SecretWrapper` ([`boundary_wrappers::secret_wrapper`], required to carry `SecretFormDescriptor::WrappingKey` with non-zero key bytes for `KMAC256` `InputFingerprint` derivation), `pub store_namespace: IdempotencyNamespace`, `pub store_timing_policy: RetentionAndLeasePolicy` ([`idempotency_store_port::declaration`]), and `pub initial_environment: OwnedHostEnvironmentState`.
//!   - `OwnedSeedHostAdapterTryNewReturn = Result<OwnedSeedHostAdapter, OwnedSeedHostError>` (over [`crate::error`]).
//! - Primary `ISeedHostPort` adapter (`OwnedSeedHostAdapter`: `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Default`, custom secret-free `Debug` printing `declaration_bundle`, `store_namespace`, `store_timing_policy`, and `finish_non_exhaustive` without exposing raw secret bytes or opaque inner port handles):
//!   - Constructed via `OwnedSeedHostAdapter::try_new(params: OwnedSeedHostAdapterConstructorParams) -> OwnedSeedHostAdapterTryNewReturn` with zero OS, network, storage, or clock I/O at construction.
//!   - Exposes read-only accessors `const fn settings(&self) -> &OwnedSeedHostSettings`, `const fn declaration_bundle(&self) -> &OwnedSeedHostDeclarationBundle`, `const fn declaration(&self) -> &SeedHostDeclaration`, `const fn store_namespace(&self) -> &IdempotencyNamespace`, and `const fn store_timing_policy(&self) -> RetentionAndLeasePolicy`.
//!   - Exposes fixed 3-arity environment-state accessors `fn environment_state(&self, params: ReadEnvironmentStateParams, payload: ReadEnvironmentStatePayload) -> OwnedHostEnvironmentState` and `fn update_environment_state(&self, params: UpdateEnvironmentStateParams, payload: UpdateEnvironmentStatePayload) -> OwnedHostEnvironmentState` (over fieldless `Copy` `ReadEnvironmentStateParams`, `ReadEnvironmentStatePayload`, `UpdateEnvironmentStatePayload`, and `UpdateEnvironmentStateParams { pub environment: OwnedHostEnvironmentState }`).
//!   - Implements `ISeedHostPort::invoke<'a>(&'a self, params: SeedHostPortParams, payload: SeedHostPortPayload) -> SeedHostPortFuture<'a>` from [`seed_host_port::port`] across all seven `SeedHostOperationKind` operations (`PinCustody`, `FinalizeCustody`, `CompensateCustody`, `UpdateHoldingPolicy`, `EvictVoluntary`, `ChallengeCustody`, `InspectArchive`), supporting both `Fresh(SeedHostInput)` and `ResumeByKey` envelopes and both standard (`lease_context: None`) and reconciled (`lease_context: Some(SeedHostLeaseContext)`) execution.
//!   - Lock-free `.await`, cancel-safety, drop-safety, and single-use ticket recovery contract:
//!     - Synchronizes all mutable in-memory coordination state (active `OwnedHostEnvironmentState`, `BTreeMap<(SeedHostObjectRole, MerkleRoot), ...>` holding cache, monotonic `lru_sequence: u64`, provisional saga overlays, and settled public output replay map aligned with `StageLeasesAndOutcomes` and `CiphertextIndex`) under one single private `std::sync::Mutex<...>` (recovering poisoned guards via `std::sync::PoisonError::into_inner` with zero `unwrap`/`expect`/`panic!`). Every lock guard is acquired and dropped strictly inside a synchronous lexical block ahead of every `.await` so zero lock guards, zero `RefCell` borrows, and zero `!Send` values cross `.await`.
//!     - Dropping an unpolled or pending `SeedHostPortFuture` ahead of `AcquireStageLease` leaves zero durable mutation, zero `CiphertextIndex` change, and zero leaked custody; dropping a pending future after durable lease grant leaves the unsettled in-flight lease in `StageLeasesAndOutcomes` to lapse cleanly to `reconcile_seed_host` from [`seed_host_port::reconcile`].
//!     - Every pre-effect refusal (`ValueRefusal` or `PreEffectFailure`, excluding `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`) extracts and returns any unconsumed `SeedHostSingleUseTicket` intact by move inside `SeedHostError`; settled (`SettledPostEffectFailure`) and unsettled (`AmbiguousInFlightFailure`) failures emit zero single-use ticket.
//!   - Split `clock-port` contract (`XA-10@v3`):
//!     - Performs direct synchronous no-deadline `read_clock` calls (`MonotonicSample` for `call_deadline_millis` deadline checks and `WallClockSample` for lease timestamps and UTC schedule-window evaluation) and performs separate future-returning deadlined `wait_clock_retry` calls strictly when retrying a transient inner-port `PreEffectFailure` within remaining deadline budget.
//!   - Canonical row encoding and `CiphertextStore` isolation (`SW-05@v2`, `PR-05`, `XA-03@v2`):
//!     - Encodes `CiphertextIndex` rows deterministically through [`canonical_codec::field_frame`] with zero persisted error objects or error codes, stores ciphertext and `3.125%`/`6.25%` outboard artifacts strictly under `FilesystemHolderScope::CiphertextStore` (`SinglePrefixTier`) and `StorageRootIdentifier::OwnedCiphertext` (`StorageBudgetDomain::CiphertextStore`), and keys holdings by `bytes64` `MerkleRoot` so one stored copy shares across compatible `SwarmLocatorKind` locators.
//! - Primary standalone four-slot factory function and signature aliases (`interface.rs` and `mod.rs`):
//!   - `ConstructOwnedSeedHostAdapterDeps { pub inner_deps: OwnedSeedHostInnerDeps }` (`Clone`, metadata-only `Debug`, `Send + Sync + 'static`).
//!   - `ConstructOwnedSeedHostAdapterParams { pub store_namespace: IdempotencyNamespace, pub store_timing_policy: RetentionAndLeasePolicy, pub initial_environment: OwnedHostEnvironmentState }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `ConstructOwnedSeedHostAdapterPayload { pub settings: OwnedSeedHostSettings, pub digest_secret: SecretWrapper }` (`!Clone`, form-descriptor-only `Debug`, `Send + Sync + 'static`).
//!   - `ConstructOwnedSeedHostAdapterSuccessReturn { pub adapter: OwnedSeedHostAdapter }` (`!Clone`, metadata-only `Debug`, `Send + Sync + 'static`).
//!   - `ConstructOwnedSeedHostAdapterReturn = Result<ConstructOwnedSeedHostAdapterSuccessReturn, OwnedSeedHostError>` and `ConstructOwnedSeedHostAdapterFn = fn(&ConstructOwnedSeedHostAdapterDeps, ConstructOwnedSeedHostAdapterParams, ConstructOwnedSeedHostAdapterPayload) -> ConstructOwnedSeedHostAdapterReturn`.
//!   - `pub fn construct_owned_seed_host_adapter(deps: &ConstructOwnedSeedHostAdapterDeps, params: ConstructOwnedSeedHostAdapterParams, payload: ConstructOwnedSeedHostAdapterPayload) -> ConstructOwnedSeedHostAdapterReturn`: delegates directly to `OwnedSeedHostAdapter::try_new`.
//! - Required adapter instrumentation (`RO-04`, `RO-05@v2`):
//!   - Every `ISeedHostPort::invoke` runs inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME` (`"owned_seed_host_invoke"`) on `OWNED_SEED_HOST_TELEMETRY_TARGET` entered synchronously via `tracing::Span::in_scope` (never holding a span enter guard across `.await`) carrying secret-free `run_key` (hex of `idempotency_key.correlation_id()`), `stage_id` (hex of `idempotency_key.stage_identity_digest()`), `idempotency_scope`, `member_id = "owned"`, `operation`, `envelope_kind` (`"fresh"` or `"resume_by_key"`), and `has_lease_context`.
//!   - Every inner family port call (`read_clock`, `wait_clock_retry`, `call_filesystem`, `call_idempotency_store`, `call_hashing`, `call_storage`, `call_transport`) executes under child span `OWNED_SEED_HOST_INNER_CALL_SPAN_NAME` (`"owned_seed_host_inner_port_call"`) carrying `member_id = "owned"`, `inner_family`, and `inner_operation`, with a structured outcome event.
//!   - Every invocation emits a structured outcome event (`outcome = "ok"` with `operation` and closed state/count fields, or `outcome = "err"` with `disposition`, `cause_kind`, and closed `refusal_detail` / `error_kind` / `recovery_action` spellings rendered strictly as identifiers and form descriptors), and emits a structured event naming the governing `OwnedSeedHostSettingsField::name()` from [`crate::settings`] on every elapsed deadline (`"call_deadline_millis"`), pause refusal (`"schedule_windows"`, `"pause_on_battery"`, `"pause_on_metered_connection"`), quota/eviction bound (`"capacity_quota"`, `"eviction_policy"`), active rate/CPU throttle (`"upload_bandwidth_limit"`, `"download_bandwidth_limit"`, `"idle_cpu_limit"`), retry wait, and lease conflict.
//!   - Zero measured durations, zero `std::time::Instant`, zero `.elapsed()`, zero `duration_millis`/`duration_micros` fields, zero telemetry-only `MonotonicSample` reads, and zero raw secret or ticket bytes appear in any span or event.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `OwnedHostEnvironmentState`, `EvaluateScheduleAndPowerGateDeps`, `EvaluateScheduleAndPowerGateParams`, `EvaluateScheduleAndPowerGatePayload`, `ReadEnvironmentStateParams`, `ReadEnvironmentStatePayload`, `UpdateEnvironmentStateParams`, `UpdateEnvironmentStatePayload`, `OwnedFilesystemCollaborator` (taking handed `port: SharedFilesystemPort` ahead of overrides), `OwnedSeedHostInnerDeps` (taking handed inner port deps ahead of overrides), `OwnedSeedHostAdapterConstructorParams`, `OwnedSeedHostAdapter`, `ConstructOwnedSeedHostAdapterDeps`, `ConstructOwnedSeedHostAdapterParams`, `ConstructOwnedSeedHostAdapterPayload`, and `ConstructOwnedSeedHostAdapterSuccessReturn`.
//!   - Production-signature function mocks `mock_evaluate_schedule_and_power_gate` (`EvaluateScheduleAndPowerGateFn`) and `mock_construct_owned_seed_host_adapter` (`ConstructOwnedSeedHostAdapterFn`), plus `OwnedSeedHostContractSubjectFactory` implementing `ISeedHostContractHarness` from [`seed_host_port::call`] and `ISeedHostPortContractSubjectFactory` from `seed_host_port::port_substitute`.
//! - Obligation proof surface (`#[cfg(test)]`):
//!   - Proves all ten requirements (`SW-03@v2`, `SW-05@v2`, `SW-07`, `ST-06`, `PR-05`, `XA-03@v2`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`) and every branch tag below via executable documentation examples and `#[cfg(test)]` unit and contract tests wiring real `concrete-hashing-ct-merkle` and `concrete-hashing-blake3-bao` (`[dev-dependencies]`) alongside `test-support` `port_substitute`s for inner OS/storage/transport/idempotency/clock ports.
//!   - Executes `run_seed_host_producer_contract` and `run_seed_host_consumer_contract` from [`seed_host_port::call`] and `run_seed_host_port_contract` from `seed_host_port::port_substitute` (covering all seven `SeedHostPortContractCheck::ALL` scenarios including `reconcile_seed_host` from [`seed_host_port::reconcile`]), alongside dropped-future cancel-safety and single-use ticket recovery tests.
//!   - Asserts required adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero production dependency, zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or ad-hoc capture harness), verifying span names, parent-child links, identifiers, outcome events, setting-named deadline/pause/bound/lease events, zero secret leakage, and zero duration fields (`RO-04`, `RO-05@v2`).
//!
//! Branches (`evaluate_schedule_and_power_gate`):
//! - `BRANCH-PAUSE-GATE-BATTERY-PAUSED`: Condition: `params.pause_on_battery` is `true` and `payload.environment.on_battery` is `true`.
//!   Decision: enforces battery-power background seeding pause ahead of metered and schedule checks (`ST-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedPauseReason::OnBatteryPower)`.
//! - `BRANCH-PAUSE-GATE-METERED-PAUSED`: Condition: battery pause is not triggered, `params.pause_on_metered_connection` is `true`, and `payload.environment.metered_network` is `true`.
//!   Decision: enforces metered-network background seeding pause ahead of schedule-window checks (`ST-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedPauseReason::MeteredNetworkActive)`.
//! - `BRANCH-PAUSE-GATE-OUTSIDE-SCHEDULE-WINDOW`: Condition: neither battery nor metered pause is triggered, `params.schedule_windows` is non-empty, and no `SeedingScheduleWindow` in `params.schedule_windows` contains `payload.utc_day` with `window.start_minute_utc() <= payload.utc_minute_of_day && payload.utc_minute_of_day < window.end_minute_utc()`.
//!   Decision: enforces half-open UTC seeding schedule windows fail-closed when the active UTC minute falls outside every configured interval (`ST-06`).
//!   Dependency: `SeedingScheduleWindow::{days, start_minute_utc, end_minute_utc}` from [`crate::settings`].
//!   Outcome: returns `Err(OwnedPauseReason::OutsideScheduleWindow)`.
//! - `BRANCH-PAUSE-GATE-ADMITTED`: Condition: neither battery nor metered pause is triggered, and either `params.schedule_windows` is empty or at least one window covers `(payload.utc_day, payload.utc_minute_of_day)`.
//!   Decision: admits background seeding and swarm transfer activity under the configured schedule and power settings (`ST-06`).
//!   Dependency: `SeedingScheduleWindow::{days, start_minute_utc, end_minute_utc}` from [`crate::settings`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`OwnedSeedHostAdapter::try_new` and `construct_owned_seed_host_adapter`):
//! - `BRANCH-ADAPTER-NEW-DECLARATION-OR-SECRET-REFUSED`: Condition: `declare_owned_seed_host` from [`crate::declaration`] returns `Err(decl_err)`, or `params.digest_secret` does not carry `SecretFormDescriptor::WrappingKey` or fails non-zero wrapping-key validation.
//!   Decision: refuses adapter construction before touching any inner port handle, preserving `OwnedSeedHostDeclarationError` unchanged (`SW-03@v2`, `XA-04@v4`).
//!   Dependency: `declare_owned_seed_host` from [`crate::declaration`], `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`], `OwnedSeedHostError::from_declaration_error` from [`crate::error`].
//!   Outcome: returns `Err(OwnedSeedHostError)` with `kind() == OwnedSeedHostFailureKind::DeclarationInvariant`.
//! - `BRANCH-ADAPTER-NEW-CLOCK-OR-FILESYSTEM-UNWIRED`: Condition: declaration and digest-secret checks pass, and either `params.inner_deps.clock_deps.members.get(&params.inner_deps.clock_identifier)` is `None`, or `params.inner_deps.filesystem` violates `identifier == FilesystemIdentifier::Os`, `declaration.identifier() == identifier`, or `declaration.holder_scope() == FilesystemHolderScope::CiphertextStore`.
//!   Decision: enforces split `clock-port` wiring (`XA-10@v3`) and `CiphertextStore` filesystem isolation (`SW-05@v2`, `PR-05`) at construction with zero I/O.
//!   Dependency: `ClockError::new` from [`clock_port::error`], `FilesystemDeclaration::{identifier, holder_scope}` from [`filesystem_port::declaration`], `FilesystemError::new` from [`filesystem_port::error`], `OwnedSeedHostError::{from_clock_error, from_filesystem_error}` from [`crate::error`].
//!   Outcome: returns `Err(OwnedSeedHostError)` with `kind() == ClockDependency` or `FilesystemDependency` preserving the inner error unchanged.
//! - `BRANCH-ADAPTER-NEW-INNER-PORT-UNWIRED`: Condition: declaration, secret, clock, and filesystem checks pass, and `storage_deps.member(StorageIdentifier::Redb)` is absent or omits `StorageRootIdentifier::OwnedCiphertext`, `transport_deps.members.get(&TransportIdentifier::Rqbit)` is absent, any `HashingIdentifier` in `bundle.inner_selections().hashing_scheme_bindings()` is absent from `hashing_deps.members`, or `idempotency_store_deps.members.get(&IdempotencyStoreIdentifier::Redb)` is absent or omits `StageLeasesAndOutcomes` / `params.store_namespace`.
//!   Decision: enforces complete least-authority inner-family collaborator wiring ahead of runtime invocation (`SW-03@v2`, `SW-05@v2`, `XA-03@v2`, `XA-04@v4`).
//!   Dependency: `StorageCallDeps::member` from [`storage_port::call`], `StorageError::from_pre_custody_refusal` from [`storage_port::error`], `TransportError::unselected_identifier` from [`transport_port::error`], `HashingError::new` from [`hashing_port::error`], `IdempotencyStoreError::from_pre_custody_refusal` from [`idempotency_store_port::error`], `OwnedSeedHostError::{from_storage_error, from_transport_error, from_hashing_error, from_idempotency_store_error}` from [`crate::error`].
//!   Outcome: returns `Err(OwnedSeedHostError)` with `kind() == StorageDependency`, `TransportDependency`, `HashingDependency`, or `IdempotencyStoreDependency`.
//! - `BRANCH-ADAPTER-NEW-VALID`: Condition: declaration, `WrappingKey` digest secret, and all six inner family collaborator checks (`clock-port`, `filesystem-port`, `storage-port`, `transport-port`, `hashing-port`, `idempotency-store-port`) pass with zero OS, network, storage, or clock I/O.
//!   Decision: constructs `OwnedSeedHostAdapter` holding validated settings, static `OwnedSeedHostDeclarationBundle`, inner collaborator handles, `digest_secret`, store namespace/timing policy, and mutex-guarded initial coordination state (wrapped in `ConstructOwnedSeedHostAdapterSuccessReturn` by `construct_owned_seed_host_adapter`).
//!   Dependency: `declare_owned_seed_host` from [`crate::declaration`].
//!   Outcome: returns `Ok(OwnedSeedHostAdapter)` (or `Ok(ConstructOwnedSeedHostAdapterSuccessReturn { adapter })`).
//!
//! Branches (`OwnedSeedHostAdapter` read-only accessors, `environment_state`, `update_environment_state`, and `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-INSPECT-ENV-AND-DEBUG`: Condition: a constructed `OwnedSeedHostAdapter` is inspected via `settings`, `declaration_bundle`, `declaration`, `store_namespace`, `store_timing_policy`, `environment_state`, `update_environment_state`, or `std::fmt::Debug::fmt`.
//!   Decision: returns stored immutable metadata directly, reads or updates `OwnedHostEnvironmentState` inside a synchronous lexical `Mutex` scope (recovering poisoned guards via `PoisonError::into_inner` with zero lock held across `.await`), and renders secret-free struct metadata via `DebugStruct::finish_non_exhaustive` without exposing raw secret bytes or opaque inner port handles.
//!   Dependency: `std::sync::Mutex::lock`, `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns exact metadata or updated `OwnedHostEnvironmentState`, or writes secret-free diagnostic text.
//!
//! Branches (`<OwnedSeedHostAdapter as ISeedHostPort>::invoke`):
//! - `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED`: Condition: `accept_seed_host` from [`seed_host_port::acceptance`] rejects `(self.declaration(), params.plan_params, input_form)` on `Fresh(input)` or plan-derived form on `ResumeByKey`, or `payload.envelope` is `ResumeByKey` on a read-only operation (`ChallengeCustody` or `InspectArchive`).
//!   Decision: refuses out-of-scope authority parameters, over-ceiling quotas, unaccepted codecs/locators/piece-geometry/ticket forms, or invalid key-only resume ahead of product receipt decoding, single-use commitment, or inner port I/O; emits an `"err"` outcome event (plus `"capacity_quota"` event on quota ceiling refusal) inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME`, extracts any `SeedHostSingleUseTicket` by move via `SeedHostInvocationEnvelope::into_single_use_ticket`, and constructs `SeedHostError::new` (`ValueRefusal`, `AuthorityScopeDenied` or `ReceiptFormRefusal`).
//!   Dependency: `accept_seed_host` from [`seed_host_port::acceptance`], `SeedHostInvocationEnvelope::into_single_use_ticket` from [`seed_host_port::declaration`], `SeedHostError::new` from [`seed_host_port::error`], `tracing`.
//!   Outcome: resolves to `Err(SeedHostError)` (`ValueRefusal`) carrying any unconsumed `SeedHostSingleUseTicket` intact by move.
//! - `BRANCH-INVOKE-DECODE-OR-FINGERPRINT-REFUSED`: Condition: pre-decode `accept_seed_host` passes on `Fresh(input)`, and any carried `protocol-products` wrapper (`DeploymentId`, `ParameterSetDigest`, `PieceGeometryProduct`, `MerkleRootProduct`, `MerkleOutboardProduct`, `MerkleVerifiedSliceProduct`, `MerkleCustodyChallengeProduct`, `SwarmLocatorProduct`) fails its owning `decode_receipt`, `SeedHostSingleUseTicket` fails borrow-only inspection, or `SeedHostInput::{compute_input_fingerprint, derive_deduplication_identity}` fails.
//!   Decision: refuses malformed encodings or invalid ticket receipts ahead of inner port calls or single-use commitment; emits an `"err"` outcome event inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME`, recovers any unconsumed `SeedHostSingleUseTicket` by move, and constructs `SeedHostError::new` (`ValueRefusal`, `BoundaryValidation`).
//!   Dependency: `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], `SeedHostInput::{compute_input_fingerprint, derive_deduplication_identity}` from [`seed_host_port::declaration`], `SeedHostError::new` from [`seed_host_port::error`], `tracing`.
//!   Outcome: resolves to `Err(SeedHostError)` (`ValueRefusal`, `BoundaryValidation`) carrying any unconsumed `SeedHostSingleUseTicket` intact by move.
//! - `BRANCH-INVOKE-CLOCK-OR-DEADLINE-EXPIRED`: Condition: synchronous direct no-deadline `read_clock` (`MonotonicSample` or `WallClockSample`) returns `Err(clock_error)` or timestamp decode fails, or monotonic time reaches `deadline_monotonic_millis = start_monotonic_millis.checked_add(settings.call_deadline_millis())` before durable lease grant (`OwnedDeadlinePhase::PreEffect`) or while an irreversible mutation is unsettled (`OwnedDeadlinePhase::AmbiguousInFlight`).
//!   Decision: wraps `clock_error` unchanged via `OwnedSeedHostError::from_clock_error`, or builds `OwnedSeedHostError::from_call_deadline_expired` recording configured `deadline_millis` with zero measured elapsed duration; emits setting-named `"call_deadline_millis"` event (on deadline expiry) and `"err"` outcome event inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME`, recovering any `SeedHostSingleUseTicket` strictly on `PreEffect` and never on `AmbiguousInFlight` (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `read_clock` from [`clock_port::call`], `OwnedSeedHostError::{from_clock_error, from_call_deadline_expired, into_seed_host_error}` from [`crate::error`], `OwnedSeedHostSettingsField::name` from [`crate::settings`], `tracing`.
//!   Outcome: resolves to `Err(SeedHostError)` preserving opaque `OwnedSeedHostError` (`ClockDependency` or `CallDeadlineExpired`) and pre-effect ticket recovery where applicable.
//! - `BRANCH-INVOKE-SCHEDULE-OR-POWER-PAUSED`: Condition: on `PinCustody` or `UpdateHoldingPolicy` enabling `ObjectSeedingDirective::Seed`, `evaluate_schedule_and_power_gate` returns `Err(pause_reason)` (`OnBatteryPower`, `MeteredNetworkActive`, or `OutsideScheduleWindow`) evaluated against wall-clock UTC time and current `OwnedHostEnvironmentState` ahead of durable custody mutation.
//!   Decision: halts before durable lease acquisition or swarm transfer; emits a setting-named structured event (`"pause_on_battery"`, `"pause_on_metered_connection"`, or `"schedule_windows"`) and `"err"` outcome event inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME`, recovers any `SeedHostSingleUseTicket` by move, and lifts `OwnedSeedHostError::from_schedule_or_power_paused` (`PreEffectFailure`, `WaitForScheduleOrPowerWindow`) into `SeedHostError` (`ST-06`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `evaluate_schedule_and_power_gate`, `OwnedSeedHostError::{from_schedule_or_power_paused, into_seed_host_error}` from [`crate::error`], `OwnedSeedHostSettingsField::name` from [`crate::settings`], `tracing`.
//!   Outcome: resolves to `Err(SeedHostError)` (`PreEffectFailure`, opaque `OwnedSeedHostError::ScheduleOrPowerPaused`) preserving any unconsumed `SeedHostSingleUseTicket` by move.
//! - `BRANCH-INVOKE-IDEMPOTENCY-LEASE-CONFLICT-OR-REPLAY`: Condition: on an irreversible operation (`PinCustody`, `FinalizeCustody`, `CompensateCustody`, `UpdateHoldingPolicy`, `EvictVoluntary`), `call_idempotency_store` (`AcquireStageLease` when `lease_context.is_none()`, or `ResumeStageByKey` / fenced settlement when `lease_context.is_some()` or `ResumeByKey`) returns a settled replay, `KeyPayloadMismatch`, `LiveLeaseConflict`, `SupersededFencingToken`, `RecordNotFound` (on `ResumeByKey`), `AlreadyClaimedSingleUseOutput`, data-only `ReplayedFailure`, or another `IdempotencyStoreError`.
//!   Decision: returns the recorded `Ok(SeedHostOutput)` verbatim on settled output replay without re-mutating custody; maps `KeyPayloadMismatch`, `LiveLeaseConflict`, `SupersededLeaseToken`, `ResumeCustodyNotFound`, `AlreadyClaimedSingleUseOutput`, and data-only `ReplayedFailure` (zero persisted error objects or error codes under `XA-03@v2`) into their exact `SeedHostRefusalDetail` variants, or wraps other `IdempotencyStoreError` values unchanged via `OwnedSeedHostError::from_idempotency_store_error`; emits lease/outcome events inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME` and recovers any unconsumed `SeedHostSingleUseTicket` strictly on pre-effect dispositions (`SW-03@v2`, `XA-03@v2`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `SeedHostError::new` from [`seed_host_port::error`], `OwnedSeedHostError::{from_idempotency_store_error, into_seed_host_error}` from [`crate::error`], `tracing`.
//!   Outcome: resolves to settled `Ok(SeedHostOutput)` on idempotent replay or `Err(SeedHostError)` preserving exact `SeedHostDisposition`, `IdempotencyStoreError` source downcasting, and pre-effect ticket recovery.
//! - `BRANCH-INVOKE-LOCAL-OUTBOARD-OR-HASHING-FAILURE`: Condition: `PinCustody` or `ChallengeCustody` encounters a missing/mismatched/truncated local `3.125%` (`CT-MERKLE-512-4K-V1`) or `6.25%` (`BLAKE3`/`Bao`) outboard or ciphertext slice (`OwnedOutboardFailureReason`), an unverified holding state on `ChallengeCustody` (`UnverifiedCustodyState`), or `call_hashing` returns `Err(hashing_error)`.
//!   Decision: fails closed ahead of committing custody or emitting `CustodyChallengeVerified`; emits an `"err"` outcome event inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME` and returns `SeedHostError` carrying `SeedHostRefusalDetail::CustodyChallengeFailed` (on `ChallengeCustody` verification failures) or opaque `OwnedSeedHostError` (`LocalOutboardIntegrity` or `HashingDependency` preserving `HashingError` unchanged) with pre-effect `SeedHostSingleUseTicket` recovery (`SW-03@v2`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_hashing` from [`hashing_port::call`], `SeedHostCustodyChallengeFailureDetail::new` and `SeedHostError::new` from [`seed_host_port::error`], `OwnedSeedHostError::{from_local_outboard_integrity, from_hashing_error, into_seed_host_error}` from [`crate::error`], `tracing`.
//!   Outcome: resolves to `Err(SeedHostError)` (`ValueRefusal` or projected `HashingDisposition`) preserving `HashingError` source downcasting and any unconsumed pre-effect ticket.
//! - `BRANCH-INVOKE-HOLDING-CONFLICT-OR-QUOTA-EXCEEDED`: Condition: `PinCustody`, `FinalizeCustody`, `CompensateCustody`, `UpdateHoldingPolicy`, or `EvictVoluntary` hits a missing holding (`HoldingNotFound`), `Obligated` eviction or downgrade attempt (`ObligatedHoldingNonEvictable`, `ObligatedHoldingDowngradeForbidden`), invalid state transition (`InvalidCustodyStateTransition`), immutable metadata mismatch (`ImmutableMetadataMismatch`), or over-quota addition after applicable `EvictVoluntaryLru` reclamation (`CapacityQuotaExceeded`).
//!   Decision: enforces monotonic `Obligated` retention and separate `CiphertextStore` quota bounds with zero partial custody mutation (`SW-05@v2`, `PR-05`); emits setting-named `"capacity_quota"` / `"eviction_policy"` event (on quota or eviction refusal) and `"err"` outcome event inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME`, returning `SeedHostError` (`ValueRefusal`, `HoldingStateConflict`, `CapacityQuotaExceeded`, or opaque `OwnedSeedHostError::HoldingPolicyConflict`) with pre-effect ticket recovery (`SW-03@v2`, `SW-05@v2`, `PR-05`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SeedHostCapacityQuota::admits_additional_bytes` and `SeedHostHoldingKind::{admits_eviction, merge_retention}` from [`seed_host_port::declaration`], `SeedHostHoldingConflictDetail::new` and `SeedHostError::new` from [`seed_host_port::error`], `OwnedSeedHostError::{from_holding_policy_conflict, into_seed_host_error}` from [`crate::error`], `OwnedSeedHostSettingsField::name` from [`crate::settings`], `tracing`.
//!   Outcome: resolves to `Err(SeedHostError)` (`ValueRefusal`) preserving any unconsumed `SeedHostSingleUseTicket` by move.
//! - `BRANCH-INVOKE-INNER-PORT-RETRY-OR-FAILURE`: Condition: inner `call_filesystem`, `call_storage`, or `call_transport` returns `Err(inner_error)` inside child span `OWNED_SEED_HOST_INNER_CALL_SPAN_NAME` (with zero lock guard held across `.await`).
//!   Decision: if `inner_error` has `PreEffectFailure` disposition and remaining `call_deadline_millis` permits a bounded retry wait, awaits deadlined `wait_clock_retry` from [`clock_port::call`] lock-free across `.await` (emitting a structured retry event) and retries; otherwise preserves `FilesystemError`, `StorageError`, or `TransportError` unchanged via `OwnedSeedHostError::{from_filesystem_error, from_storage_error, from_transport_error}`, emits `"err"` outcome events inside both spans, and lifts into `SeedHostError` with pre-effect ticket recovery strictly on `ValueRefusal`/`PreEffectFailure` and zero ticket on `AmbiguousInFlightFailure`/`SettledPostEffectFailure` (`SW-03@v2`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_filesystem` from [`filesystem_port::call`], `call_storage` from [`storage_port::call`], `call_transport` from [`transport_port::call`], `wait_clock_retry` from [`clock_port::call`], `OwnedSeedHostError::{from_filesystem_error, from_storage_error, from_transport_error, into_seed_host_error}` from [`crate::error`], `tracing`.
//!   Outcome: retries after bounded `wait_clock_retry` or resolves to `Err(SeedHostError)` preserving opaque `OwnedSeedHostError` and unchanged inner error downcasting via `Error::source()`.
//! - `BRANCH-INVOKE-PIN-AND-SETTLEMENT-SUCCESS`: Condition: `PinCustody` (verifying outboards/slices via `call_hashing`, writing ciphertext/outboard artifacts under `FilesystemHolderScope::CiphertextStore` via `call_filesystem`, persisting `FieldFrame`-encoded `CiphertextIndex` rows under `StorageBudgetDomain::CiphertextStore` via `call_storage` with `Obligated`-dominating `merge_retention`, staging via `call_transport`, committing any `SeedHostSingleUseTicket`, and settling `StageLeasesAndOutcomes` via `call_idempotency_store`), `FinalizeCustody` (promoting `Provisional` custody to `VerifiedSeeding`/`VerifiedPaused`), or `CompensateCustody` (removing `Provisional` saga custody and settling compensation) succeeds within `call_deadline_millis`.
//!   Decision: updates in-memory holding cache inside a lexical `Mutex` scope dropped ahead of every `.await`, settles data-only public output metadata in `StageLeasesAndOutcomes` (zero persisted errors under `XA-03@v2`), emits `"ok"` outcome events inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME` (plus setting-named `"eviction_policy"` event whenever `EvictVoluntaryLru` reclaimed voluntary entries) with zero measured durations, and returns `SeedHostOutput` directly (`SW-03@v2`, `SW-05@v2`, `PR-05`, `XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `FieldFrameCodec::encode_frame` from [`canonical_codec::field_frame`], `call_hashing` from [`hashing_port::call`], `call_filesystem` from [`filesystem_port::call`], `call_storage` from [`storage_port::call`], `call_transport` from [`transport_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], `SeedHostSingleUseTicket::commit_for_custody_or_emission` and `SeedHostOutput::try_new` from [`seed_host_port::declaration`], `tracing`.
//!   Outcome: resolves to `Ok(SeedHostOutput)` (`CustodyPinned`, `CustodyFinalized`, or `CustodyCompensated`) conforming to `accept_seed_host`'s `SeedHostOutputForm`.
//! - `BRANCH-INVOKE-POLICY-EVICT-CHALLENGE-OR-ARCHIVE-SUCCESS`: Condition: `UpdateHoldingPolicy` (monotonic `merge_retention` and `ObjectSeedingDirective` update persisted in `CiphertextIndex` and settled in `StageLeasesAndOutcomes`), `EvictVoluntary` (reclaiming strictly `Voluntary` holdings bounded by `MAX_EVICTED_ROOTS_PER_CALL` while leaving every `Obligated` holding untouched), `ChallengeCustody` (read-only local outboard Merkle verification via `call_hashing` emitting `AuditPacket` with `SeedHostCustodyAuditStatus::LocalOutboard`), or `InspectArchive` (read-only verified archive snapshot surfacing strictly `VerifiedSeeding`/`VerifiedPaused` holdings bounded by `MAX_ARCHIVE_HOLDING_RECORDS` alongside `SeedHostCapacitySnapshot`) succeeds within `call_deadline_millis`.
//!   Decision: filters `InspectArchive` to `custody_state.is_visible_in_archive() == true` excluding `Provisional` and `ResumingTransfer` entries (`SW-07`), maintains `obligated_bytes + voluntary_bytes == total_held_bytes` across `SeedHostCapacitySnapshot`, emits `"ok"` outcome events inside `OWNED_SEED_HOST_INVOKE_SPAN_NAME` with zero measured durations, and returns `SeedHostOutput` directly (`SW-03@v2`, `SW-05@v2`, `SW-07`, `PR-05`, `XA-03@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `FieldFrameCodec::encode_frame` from [`canonical_codec::field_frame`], `call_hashing` from [`hashing_port::call`], `call_filesystem` from [`filesystem_port::call`], `call_storage` from [`storage_port::call`], `call_idempotency_store` from [`idempotency_store_port::call`], `SeedHostHoldingRecord::try_new`, `SeedHostCapacitySnapshot::try_new`, and `SeedHostOutput::try_new` from [`seed_host_port::declaration`], `tracing`.
//!   Outcome: resolves to `Ok(SeedHostOutput)` (`HoldingPolicyUpdated`, `VoluntaryEvicted`, `CustodyChallengeVerified`, or `ArchiveSnapshot`) conforming to `accept_seed_host`'s `SeedHostOutputForm`.

mod adapter_impl;
mod inner_clock;
mod inner_ports;
mod interface;
mod invoke_admissibility;
mod invoke_exec;
mod invoke_fresh;
mod invoke_helpers;
mod invoke_intake;
mod invoke_intake_pin;
mod invoke_persist;
mod invoke_queries;
mod invoke_resume;
mod invoke_store;
mod telemetry;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
mod mock_contract;

#[cfg(any(test, feature = "test-support"))]
mod mock_contract_fixture;

#[cfg(any(test, feature = "test-support"))]
mod mock_defaults;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_invoke;

#[cfg(test)]
mod test_invoke_lifecycle;

#[cfg(test)]
mod test_telemetry_and_contract;

pub use adapter_impl::{construct_owned_seed_host_adapter, evaluate_schedule_and_power_gate};

pub use interface::{
    ConstructOwnedSeedHostAdapterDeps, ConstructOwnedSeedHostAdapterFn,
    ConstructOwnedSeedHostAdapterParams, ConstructOwnedSeedHostAdapterPayload,
    ConstructOwnedSeedHostAdapterReturn, ConstructOwnedSeedHostAdapterSuccessReturn,
    EvaluateScheduleAndPowerGateDeps, EvaluateScheduleAndPowerGateFn,
    EvaluateScheduleAndPowerGateParams, EvaluateScheduleAndPowerGatePayload,
    EvaluateScheduleAndPowerGateReturn, OWNED_SEED_HOST_DEFAULT_STORE_NAMESPACE,
    OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION, OWNED_SEED_HOST_INNER_CALL_SPAN_NAME,
    OWNED_SEED_HOST_INVOKE_SPAN_NAME, OWNED_SEED_HOST_OUTCOME_SLOT_INDEX,
    OWNED_SEED_HOST_TELEMETRY_TARGET, OWNED_SEED_HOST_TICKET_SLOT_INDEX,
    OwnedFilesystemCollaborator, OwnedHostEnvironmentState, OwnedSeedHostAdapter,
    OwnedSeedHostAdapterConstructorParams, OwnedSeedHostAdapterTryNewReturn,
    OwnedSeedHostInnerDeps, ReadEnvironmentStateParams, ReadEnvironmentStatePayload,
    SharedClockCallDeps, SharedFilesystemPort, UpdateEnvironmentStateParams,
    UpdateEnvironmentStatePayload,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    ConstructOwnedSeedHostAdapterDepsOverrides, ConstructOwnedSeedHostAdapterParamsOverrides,
    ConstructOwnedSeedHostAdapterPayloadOverrides,
    ConstructOwnedSeedHostAdapterSuccessReturnOverrides, EvaluateScheduleAndPowerGateDepsOverrides,
    EvaluateScheduleAndPowerGateParamsOverrides, EvaluateScheduleAndPowerGatePayloadOverrides,
    OwnedFilesystemCollaboratorOverrides, OwnedHostEnvironmentStateOverrides,
    OwnedSeedHostAdapterConstructorParamsOverrides, OwnedSeedHostAdapterOverrides,
    OwnedSeedHostContractSubjectFactory, OwnedSeedHostContractSubjectFactoryConstructorParams,
    OwnedSeedHostInnerDepsOverrides, ReadEnvironmentStateParamsOverrides,
    ReadEnvironmentStatePayloadOverrides, UpdateEnvironmentStateParamsOverrides,
    UpdateEnvironmentStatePayloadOverrides, build_construct_owned_seed_host_adapter_deps,
    build_construct_owned_seed_host_adapter_params,
    build_construct_owned_seed_host_adapter_payload,
    build_construct_owned_seed_host_adapter_success_return,
    build_evaluate_schedule_and_power_gate_deps, build_evaluate_schedule_and_power_gate_params,
    build_evaluate_schedule_and_power_gate_payload, build_owned_filesystem_collaborator,
    build_owned_host_environment_state, build_owned_seed_host_adapter,
    build_owned_seed_host_adapter_constructor_params, build_owned_seed_host_inner_deps,
    build_read_environment_state_params, build_read_environment_state_payload,
    build_update_environment_state_params, build_update_environment_state_payload,
    mock_construct_owned_seed_host_adapter, mock_evaluate_schedule_and_power_gate,
};
