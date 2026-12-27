//! Thread-safe uniquely owned `OwnedSeedHostError`, closed local-custody failure and recovery identifiers, single-use ticket move recovery, and `SeedHostError` conversion over [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`clock_port::declaration`], [`clock_port::error`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`storage_port::declaration`], [`storage_port::error`], [`transport_port::declaration`], [`transport_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`seed_host_port::declaration`], and [`seed_host_port::error`].
//!
//! Cross-references:
//! - [`crate::declaration`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`transport_port::declaration`]
//! - [`transport_port::error`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`seed_host_port::declaration`]
//! - [`seed_host_port::error`]
//!
//! This adapter error folder sits directly above [`crate::declaration`] and the seven inner/owning family port declaration and error folders inside `adapter-seed-host-owned` with zero sibling concrete or adapter dependencies, zero `tracing` or `telemetry-capture` dependencies (telemetry reporting belongs exclusively to `adapter-seed-host-owned/adapter`), and zero leaked OS, `redb`, or `librqbit` vendor types on the public surface.
//! It preserves inner `ClockError` ([`clock_port::error`]), `FilesystemError` ([`filesystem_port::error`]), `IdempotencyStoreError` ([`idempotency_store_port::error`]), `StorageError` ([`storage_port::error`]), `TransportError` ([`transport_port::error`]), `HashingError` ([`hashing_port::error`]), and `OwnedSeedHostDeclarationError` ([`crate::declaration`]) causes unchanged for typed reference downcasting.
//! It classifies local outboard integrity, holding-policy, pause-window, and call-deadline failures behind closed totally ordered identifiers, carries unconsumed `SeedHostSingleUseTicket` ([`seed_host_port::declaration`]) inputs by move strictly on pre-effect dispositions (`ValueRefusal` and `PreEffectFailure`), and projects every failure onto its concrete-independent `SeedHostDisposition` ([`seed_host_port::error`]) and actionable, secret-free recovery guidance (`SW-03@v2`, `XA-04@v4`).
//! Because `OwnedSeedHostError` represents post-admission runtime and dependency failures during owned local ciphertext and sidecar custody, it remains strictly distinct from pre-fold configuration and declaration refusals.
//!
//! Requirements:
//! - `SW-03@v2`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types (zero shared word prefix or suffix across any closed enum's variants, zero `Arc` or `Rc`, zero `unsafe`, zero production `Default` implementations, zero raw secret bytes, and zero vendor, `std::io::Error`, or `tokio` types on the public surface):
//! - Closed-set diagnostic, local-outboard, holding-policy, pause-window, and recovery-action identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), all omitting `std::fmt::Display` so boundary rendering routes exclusively through exhaustive `const fn name(self) -> &'static str` with derived `Ord` matching strictly ascending `ALL`:
//!   - `OwnedSeedHostFailureKind` (`ALL: [Self; 11]`): `DeclarationInvariant` (`"declaration_invariant"`), `ClockDependency` (`"clock_dependency"`), `FilesystemDependency` (`"filesystem_dependency"`), `IdempotencyStoreDependency` (`"idempotency_store_dependency"`), `StorageDependency` (`"storage_dependency"`), `TransportDependency` (`"transport_dependency"`), `HashingDependency` (`"hashing_dependency"`), `LocalOutboardIntegrity` (`"local_outboard_integrity"`), `HoldingPolicyConflict` (`"holding_policy_conflict"`), `ScheduleOrPowerPaused` (`"schedule_or_power_paused"`), and `CallDeadlineExpired` (`"call_deadline_expired"`).
//!   - `OwnedOutboardFailureReason` (`ALL: [Self; 4]`): `MissingOutboardArtifact` (`"missing_outboard_artifact"`), `OutboardLengthMismatch` (`"outboard_length_mismatch"`), `RootDigestMismatch` (`"root_digest_mismatch"`), and `TruncatedCiphertextPayload` (`"truncated_ciphertext_payload"`).
//!     Rationale: classifies local `3.125%` (`CT-MERKLE-512-4K-V1`) and `6.25%` (`BLAKE3`/`Bao`) outboard and ciphertext verification failures without echoing raw file bytes or filesystem paths into diagnostics.
//!   - `OwnedHoldingPolicyConflictReason` (`ALL: [Self; 4]`): `ObligatedNonEvictable` (`"obligated_non_evictable"`), `QuotaExhausted` (`"quota_exhausted"`), `InvalidCustodyTransition` (`"invalid_custody_transition"`), and `MissingHoldingRecord` (`"missing_holding_record"`).
//!   - `OwnedPauseReason` (`ALL: [Self; 3]`): `OutsideScheduleWindow` (`"outside_schedule_window"`), `OnBatteryPower` (`"on_battery_power"`), and `MeteredNetworkActive` (`"metered_network_active"`).
//!   - `OwnedSeedHostRecoveryAction` (`ALL: [Self; 7]`): `CheckDeclarationOrAuthorityScope` (`"check_declaration_or_authority_scope"`), `RetryWithBoundedBackoff` (`"retry_with_bounded_backoff"`), `ReconcileInFlightCustody` (`"reconcile_in_flight_custody"`), `InspectLocalOutboardAndRefetch` (`"inspect_local_outboard_and_refetch"`), `InspectCiphertextQuotaAndRetention` (`"inspect_ciphertext_quota_and_retention"`), `WaitForScheduleOrPowerWindow` (`"wait_for_schedule_or_power_window"`), and `InspectSettledCustodyState` (`"inspect_settled_custody_state"`), pairing every failure with actionable, secret-free recovery guidance that never suggests bypassing Merkle verification or weakening custody invariants (`XA-04@v4`).
//! - Closed deadline phase and single-use ticket attachment refusal types:
//!   - `OwnedDeadlinePhase` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`): `PreEffect { unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }` (mapping to `SeedHostDisposition::PreEffectFailure`) and `AmbiguousInFlight` (mapping to `SeedHostDisposition::AmbiguousInFlightFailure` with zero single-use ticket by type).
//!   - `OwnedSeedHostTicketAttachReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `Error::source` returning `None`): `DispositionForbidsSingleUseRecovery { disposition: SeedHostDisposition }` and `TicketAlreadyAttached`.
//!   - `OwnedSeedHostTicketAttachError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `std::error::Error` delegating `source` to `Some(&self.reason)`, `PartialEq` and `Eq` across all build configurations) pairing `reason: OwnedSeedHostTicketAttachReason`, `error: OwnedSeedHostError`, and `unconsumed_ticket: SeedHostSingleUseTicket`, exposing `reason(&self) -> OwnedSeedHostTicketAttachReason`, `error(&self) -> &OwnedSeedHostError`, and consuming `into_parts(self) -> OwnedSeedHostTicketAttachErrorParts` (`{ pub reason: OwnedSeedHostTicketAttachReason, pub error: OwnedSeedHostError, pub unconsumed_ticket: SeedHostSingleUseTicket }`) so failed ticket attachment never drops a move-only `SeedHostSingleUseTicket`.
//!   - Named two-arm return alias: `pub type OwnedSeedHostAttachTicketReturn = Result<OwnedSeedHostError, OwnedSeedHostTicketAttachError>;`.
//! - Named single-struct constructor parameter types (`Debug`, `Send + Sync + 'static`; inner-dependency parameter structs also implement `PartialEq` and `Eq`, while ticket-carrying leaf parameter structs implement `PartialEq` and `Eq` under `#[cfg(any(test, feature = "test-support"))]`):
//!   - `OwnedDeclarationInvariantErrorParams { pub operation: Option<SeedHostOperationKind>, pub source: OwnedSeedHostDeclarationError, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }`.
//!   - `OwnedClockDependencyErrorParams { pub operation: Option<SeedHostOperationKind>, pub clock_operation: ClockOperationKind, pub source: ClockError }`.
//!   - `OwnedFilesystemDependencyErrorParams { pub operation: Option<SeedHostOperationKind>, pub filesystem_operation: FilesystemOperationKind, pub source: FilesystemError }`.
//!   - `OwnedIdempotencyStoreDependencyErrorParams { pub operation: Option<SeedHostOperationKind>, pub store_operation: IdempotencyStoreOperationKind, pub source: IdempotencyStoreError }`.
//!   - `OwnedStorageDependencyErrorParams { pub operation: Option<SeedHostOperationKind>, pub storage_table: StorageTableId, pub source: StorageError }`.
//!   - `OwnedTransportDependencyErrorParams { pub operation: Option<SeedHostOperationKind>, pub transport_operation: TransportOperationKind, pub source: TransportError }`.
//!   - `OwnedHashingDependencyErrorParams { pub operation: Option<SeedHostOperationKind>, pub hashing_operation: HashingOperationKind, pub source: HashingError }`.
//!   - `OwnedLocalOutboardIntegrityErrorParams { pub operation: Option<SeedHostOperationKind>, pub reason: OwnedOutboardFailureReason, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }`.
//!   - `OwnedHoldingPolicyConflictErrorParams { pub operation: Option<SeedHostOperationKind>, pub reason: OwnedHoldingPolicyConflictReason, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }`.
//!   - `OwnedScheduleOrPowerPausedErrorParams { pub operation: Option<SeedHostOperationKind>, pub reason: OwnedPauseReason, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }`.
//!   - `OwnedCallDeadlineExpiredErrorParams { pub operation: Option<SeedHostOperationKind>, pub deadline_millis: u64, pub phase: OwnedDeadlinePhase }` (recording the configured operational deadline ceiling with zero measured elapsed duration).
//! - Pointer-sized, uniquely owned, thread-safe member error `OwnedSeedHostError` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, prohibiting `Arc` or `Rc`):
//!   - Holds private `repr: Box<OwnedSeedHostErrorRepr>` so `std::mem::size_of::<OwnedSeedHostError>() == std::mem::size_of::<usize>()` (`<= 128` bytes, keeping every `Result<_, OwnedSeedHostError>` within `clippy::result_large_err` bounds while preserving unique `!Clone` ownership over all six inner family errors and `Option<SeedHostSingleUseTicket>`).
//!   - Total constructors (each infallible with zero `unwrap`/`expect`/`panic!`):
//!     - Dependency constructors: `from_declaration_error(OwnedDeclarationInvariantErrorParams) -> Self`, `from_clock_error(OwnedClockDependencyErrorParams) -> Self`, `from_filesystem_error(OwnedFilesystemDependencyErrorParams) -> Self`, `from_idempotency_store_error(OwnedIdempotencyStoreDependencyErrorParams) -> Self`, `from_storage_error(OwnedStorageDependencyErrorParams) -> Self`, `from_transport_error(OwnedTransportDependencyErrorParams) -> Self`, and `from_hashing_error(OwnedHashingDependencyErrorParams) -> Self`.
//!     - Leaf constructors: `from_local_outboard_integrity(OwnedLocalOutboardIntegrityErrorParams) -> Self`, `from_holding_policy_conflict(OwnedHoldingPolicyConflictErrorParams) -> Self`, `from_schedule_or_power_paused(OwnedScheduleOrPowerPausedErrorParams) -> Self`, and `from_call_deadline_expired(OwnedCallDeadlineExpiredErrorParams) -> Self`.
//!   - Move-preserving pre-effect ticket attachment: `try_with_unconsumed_ticket(self, ticket: SeedHostSingleUseTicket) -> OwnedSeedHostAttachTicketReturn`, attaching `ticket` strictly when `self.disposition().admits_single_use_recovery()` holds and no ticket is already attached, otherwise returning `Err(OwnedSeedHostTicketAttachError)` carrying both `self` and `ticket` intact by move.
//!   - Read-only accessors:
//!     - Core metadata: `const fn member(&self) -> SeedHostIdentifier` (always `SeedHostIdentifier::Owned` from [`seed_host_port::declaration`]), `fn operation(&self) -> Option<SeedHostOperationKind>`, `fn kind(&self) -> OwnedSeedHostFailureKind`, `fn disposition(&self) -> SeedHostDisposition` (from [`seed_host_port::error`]), and `fn recovery_action(&self) -> OwnedSeedHostRecoveryAction`.
//!     - Inner dependency accessors: `fn declaration_error(&self) -> Option<&OwnedSeedHostDeclarationError>`, `fn clock_operation(&self) -> Option<ClockOperationKind>`, `fn clock_error(&self) -> Option<&ClockError>`, `fn filesystem_operation(&self) -> Option<FilesystemOperationKind>`, `fn filesystem_error(&self) -> Option<&FilesystemError>`, `fn idempotency_store_operation(&self) -> Option<IdempotencyStoreOperationKind>`, `fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `fn storage_table(&self) -> Option<StorageTableId>`, `fn storage_error(&self) -> Option<&StorageError>`, `fn transport_operation(&self) -> Option<TransportOperationKind>`, `fn transport_error(&self) -> Option<&TransportError>`, `fn hashing_operation(&self) -> Option<HashingOperationKind>`, and `fn hashing_error(&self) -> Option<&HashingError>`.
//!     - Leaf and ticket accessors: `fn outboard_failure_reason(&self) -> Option<OwnedOutboardFailureReason>`, `fn holding_policy_conflict_reason(&self) -> Option<OwnedHoldingPolicyConflictReason>`, `fn pause_reason(&self) -> Option<OwnedPauseReason>`, `fn deadline_millis(&self) -> Option<u64>`, `fn has_unconsumed_single_use_ticket(&self) -> bool`, and `fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>` (from [`boundary_wrappers::single_use_wrapper`]).
//!   - Consuming single-use recovery and family-error conversion:
//!     - `into_unconsumed_single_use_ticket(self) -> Option<SeedHostSingleUseTicket>` extracting any held ticket by move.
//!     - `split_unconsumed_single_use_ticket(self) -> OwnedSeedHostErrorSplit` over `OwnedSeedHostErrorSplit { pub error_without_ticket: OwnedSeedHostError, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq` and `Eq`).
//!     - `into_seed_host_error(self) -> SeedHostError` splitting any unconsumed `SeedHostSingleUseTicket` out of `self` and moving `error_without_ticket` unchanged into `SeedHostError::new` via `SeedHostInfallibleCause::from_member_source` and `SeedHostDisposition::classify_phase` from [`seed_host_port::error`] with `SeedHostIdentifier::Owned`.
//!       Rationale: lifting the ticket onto the outer `SeedHostError` while keeping `error_without_ticket` boxed as the opaque member source lets callers recover `&OwnedSeedHostError` via `SeedHostError::downcast_member_source::<OwnedSeedHostError>()` and recover the unconsumed `SeedHostSingleUseTicket` via `SeedHostError::into_unconsumed_single_use_ticket()` without cloning or losing ownership.
//!   - Outer equality and diagnostics: implements outer `PartialEq` and `Eq` across all build configurations (delegating to inner error `PartialEq` and comparing `SeedHostSingleUseTicket` via constant-time `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and via `SingleUseFormDescriptor` metadata outside test builds so production code never compares raw ticket bytes).
//!     Implements form-descriptor-only secret-free `std::fmt::Display` rendering canonical `name()` spellings and numeric bounds without raw payload bytes or `Debug` formatting, and `std::error::Error::source` returning `Some(source)` unchanged on all seven inner-dependency variants and `None` on all four leaf failure variants.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `OwnedDeclarationInvariantErrorParams`, `OwnedClockDependencyErrorParams`, `OwnedFilesystemDependencyErrorParams`, `OwnedIdempotencyStoreDependencyErrorParams`, `OwnedStorageDependencyErrorParams`, `OwnedTransportDependencyErrorParams`, and `OwnedHashingDependencyErrorParams`.
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `OwnedLocalOutboardIntegrityErrorParams`, `OwnedHoldingPolicyConflictErrorParams`, `OwnedScheduleOrPowerPausedErrorParams`, `OwnedCallDeadlineExpiredErrorParams`, `OwnedSeedHostError`, `OwnedSeedHostErrorSplit`, and `OwnedSeedHostTicketAttachError`, constructing `OwnedSeedHostDeclarationError::SeedHostDeclaration(...)` from [`crate::declaration`] and composing upstream `build_*` builders from [`clock_port::error`], [`filesystem_port::error`], [`idempotency_store_port::error`], [`storage_port::error`], [`transport_port::error`], [`hashing_port::error`], and [`seed_host_port::declaration`].
//!
//! Branches (`name` on `OwnedSeedHostFailureKind`, `OwnedOutboardFailureReason`, `OwnedHoldingPolicyConflictReason`, `OwnedPauseReason`, and `OwnedSeedHostRecoveryAction`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `OwnedSeedHostFailureKind`, `OwnedOutboardFailureReason`, `OwnedHoldingPolicyConflictReason`, `OwnedPauseReason`, or `OwnedSeedHostRecoveryAction` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//!
//! Branches (canonical closed-set ordering across `OwnedSeedHostFailureKind`, `OwnedOutboardFailureReason`, `OwnedHoldingPolicyConflictReason`, `OwnedPauseReason`, and `OwnedSeedHostRecoveryAction`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of each identifier enum's `ALL` slice are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) ranks every closed set strictly in ascending declaration order matching its `ALL` slice. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (`OwnedSeedHostError` total constructors and read-only accessors):
//! - `BRANCH-ERROR-FROM-DECLARATION`: Condition: `OwnedSeedHostError::from_declaration_error(params)` receives `OwnedDeclarationInvariantErrorParams { operation, source, unconsumed_single_use_ticket }`.
//!   Decision: moves `operation`, `source`, and any `unconsumed_single_use_ticket` unchanged into boxed `OwnedSeedHostErrorRepr::DeclarationInvariant` (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `member() == SeedHostIdentifier::Owned`, `kind() == OwnedSeedHostFailureKind::DeclarationInvariant`, `declaration_error() == Some(&source)`, matching `operation()` and ticket accessors, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-CLOCK`: Condition: `OwnedSeedHostError::from_clock_error(params)` receives `OwnedClockDependencyErrorParams { operation, clock_operation, source }`.
//!   Decision: moves `operation`, `clock_operation`, and uniquely owned `source` unchanged into boxed `OwnedSeedHostErrorRepr::ClockDependency` with `unconsumed_single_use_ticket: None` (`XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `kind() == OwnedSeedHostFailureKind::ClockDependency`, `clock_operation() == Some(clock_operation)`, `clock_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-FILESYSTEM`: Condition: `OwnedSeedHostError::from_filesystem_error(params)` receives `OwnedFilesystemDependencyErrorParams { operation, filesystem_operation, source }`.
//!   Decision: moves `operation`, `filesystem_operation`, and uniquely owned `source` unchanged into boxed `OwnedSeedHostErrorRepr::FilesystemDependency` with `unconsumed_single_use_ticket: None` (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `kind() == OwnedSeedHostFailureKind::FilesystemDependency`, `filesystem_operation() == Some(filesystem_operation)`, `filesystem_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-IDEMPOTENCY-STORE`: Condition: `OwnedSeedHostError::from_idempotency_store_error(params)` receives `OwnedIdempotencyStoreDependencyErrorParams { operation, store_operation, source }`.
//!   Decision: moves `operation`, `store_operation`, and uniquely owned `source` unchanged into boxed `OwnedSeedHostErrorRepr::IdempotencyStoreDependency` with `unconsumed_single_use_ticket: None` (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `kind() == OwnedSeedHostFailureKind::IdempotencyStoreDependency`, `idempotency_store_operation() == Some(store_operation)`, `idempotency_store_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-STORAGE`: Condition: `OwnedSeedHostError::from_storage_error(params)` receives `OwnedStorageDependencyErrorParams { operation, storage_table, source }`.
//!   Decision: moves `operation`, `storage_table`, and uniquely owned `source` unchanged into boxed `OwnedSeedHostErrorRepr::StorageDependency` with `unconsumed_single_use_ticket: None` (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `kind() == OwnedSeedHostFailureKind::StorageDependency`, `storage_table() == Some(storage_table)`, `storage_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-TRANSPORT`: Condition: `OwnedSeedHostError::from_transport_error(params)` receives `OwnedTransportDependencyErrorParams { operation, transport_operation, source }`.
//!   Decision: moves `operation`, `transport_operation`, and uniquely owned `source` unchanged into boxed `OwnedSeedHostErrorRepr::TransportDependency` with `unconsumed_single_use_ticket: None` (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `kind() == OwnedSeedHostFailureKind::TransportDependency`, `transport_operation() == Some(transport_operation)`, `transport_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-HASHING`: Condition: `OwnedSeedHostError::from_hashing_error(params)` receives `OwnedHashingDependencyErrorParams { operation, hashing_operation, source }`.
//!   Decision: moves `operation`, `hashing_operation`, and uniquely owned `source` unchanged into boxed `OwnedSeedHostErrorRepr::HashingDependency` with `unconsumed_single_use_ticket: None` (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `kind() == OwnedSeedHostFailureKind::HashingDependency`, `hashing_operation() == Some(hashing_operation)`, `hashing_error() == Some(&source)`, and all other variant accessors returning `None`.
//! - `BRANCH-ERROR-FROM-LOCAL-LEAF`: Condition: `from_local_outboard_integrity`, `from_holding_policy_conflict`, or `from_schedule_or_power_paused` receives its parameter struct.
//!   Decision: moves `operation`, the closed leaf reason identifier, and any `unconsumed_single_use_ticket` into boxed `LocalOutboardIntegrity`, `HoldingPolicyConflict`, or `ScheduleOrPowerPaused` with zero raw payload bytes or vendor handles (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with matching `kind()`, leaf reason accessor, and `None` from all inner-dependency accessors.
//! - `BRANCH-ERROR-FROM-CALL-DEADLINE`: Condition: `from_call_deadline_expired(params)` receives `OwnedCallDeadlineExpiredErrorParams { operation, deadline_millis, phase }`.
//!   Decision: stores `operation`, configured `deadline_millis` (with zero measured elapsed duration), `OwnedDeadlinePhase::PreEffect { unconsumed_single_use_ticket }` (mapping to `PreEffectFailure` and retaining any ticket) or `OwnedDeadlinePhase::AmbiguousInFlight` (mapping to `AmbiguousInFlightFailure` with `unconsumed_single_use_ticket: None`) inside boxed `CallDeadlineExpired` (`SW-03@v2`, `XA-04@v4`). Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `OwnedSeedHostError` with `kind() == OwnedSeedHostFailureKind::CallDeadlineExpired`, `deadline_millis() == Some(deadline_millis)`, and `None` from all dependency and other leaf accessors.
//!
//! Branches (`OwnedSeedHostError::try_with_unconsumed_ticket`):
//! - `BRANCH-ATTACH-TICKET-ADMITTED`: Condition: `self.disposition().admits_single_use_recovery()` is `true` (`ValueRefusal` or `PreEffectFailure`) and `self.has_unconsumed_single_use_ticket()` is `false`.
//!   Decision: moves `ticket` into private `unconsumed_single_use_ticket` custody on `self` without cloning (`SW-03@v2`). Dependency: `OwnedSeedHostError::disposition`, `SeedHostDisposition::admits_single_use_recovery` from [`seed_host_port::error`].
//!   Outcome: returns `Ok(OwnedSeedHostError)` with `has_unconsumed_single_use_ticket() == true`.
//! - `BRANCH-ATTACH-TICKET-FORBIDDEN-DISPOSITION`: Condition: `self.disposition().admits_single_use_recovery()` is `false` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: refuses attaching an unconsumed single-use ticket to a settled or ambiguous in-flight failure and returns both `self` and `ticket` intact by move (`SW-03@v2`). Dependency: `OwnedSeedHostError::disposition`, `SeedHostDisposition::admits_single_use_recovery` from [`seed_host_port::error`].
//!   Outcome: returns `Err(OwnedSeedHostTicketAttachError)` carrying `OwnedSeedHostTicketAttachReason::DispositionForbidsSingleUseRecovery { disposition }`, `self`, and `ticket`.
//! - `BRANCH-ATTACH-TICKET-ALREADY-ATTACHED`: Condition: `self.disposition().admits_single_use_recovery()` is `true` and `self.has_unconsumed_single_use_ticket()` is already `true`.
//!   Decision: refuses overwriting an existing unconsumed single-use ticket and returns both `self` and the incoming `ticket` intact by move (`SW-03@v2`). Dependency: `OwnedSeedHostError::disposition`, `SeedHostDisposition::admits_single_use_recovery` from [`seed_host_port::error`].
//!   Outcome: returns `Err(OwnedSeedHostTicketAttachError)` carrying `OwnedSeedHostTicketAttachReason::TicketAlreadyAttached`, `self`, and `ticket`.
//!
//! Branches (`OwnedSeedHostError::disposition`):
//! - `BRANCH-DISPOSITION-FROM-INNER-PORT-ERROR`: Condition: `self` is `ClockDependency`, `FilesystemDependency`, `IdempotencyStoreDependency`, `StorageDependency`, `TransportDependency`, or `HashingDependency`.
//!   Decision: exhaustive `match` over the inner family error's disposition (`ClockDisposition`, `FilesystemDisposition`, `IdempotencyStoreDisposition`, `StorageDisposition`, `TransportDisposition`, or `HashingDisposition`) preserves `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` one-to-one onto `SeedHostDisposition` (`SW-03@v2`, `XA-04@v4`).
//!   Dependency: `ClockError::disposition` ([`clock_port::error`]), `FilesystemError::disposition` ([`filesystem_port::error`]), `IdempotencyStoreError::disposition` ([`idempotency_store_port::error`]), `StorageError::disposition` ([`storage_port::error`]), `TransportError::disposition` ([`transport_port::error`]), `HashingError::disposition` ([`hashing_port::error`]).
//!   Outcome: returns the matching concrete-independent `SeedHostDisposition`.
//! - `BRANCH-DISPOSITION-VALUE-REFUSAL`: Condition: `self` is `DeclarationInvariant`, `LocalOutboardIntegrity`, or `HoldingPolicyConflict`.
//!   Decision: classifies declaration invariants, pre-commit local outboard verification mismatches, and holding-policy or non-evictable `Obligated` conflicts as `SeedHostDisposition::ValueRefusal` with zero irreversible effect performed (`SW-03@v2`). Dependency: none.
//!   Outcome: returns `SeedHostDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-PRE-EFFECT-OR-AMBIGUOUS-LEAF`: Condition: `self` is `ScheduleOrPowerPaused` or `CallDeadlineExpired`.
//!   Decision: classifies `ScheduleOrPowerPaused` and pre-effect `CallDeadlineExpired` as `SeedHostDisposition::PreEffectFailure`, and classifies in-flight `CallDeadlineExpired` as `SeedHostDisposition::AmbiguousInFlightFailure` (`SW-03@v2`). Dependency: none.
//!   Outcome: returns `SeedHostDisposition::PreEffectFailure` or `SeedHostDisposition::AmbiguousInFlightFailure`.
//!
//! Branches (`OwnedSeedHostError::recovery_action`):
//! - `BRANCH-RECOVERY-RECONCILE-IN-FLIGHT`: Condition: `self.disposition() == SeedHostDisposition::AmbiguousInFlightFailure`.
//!   Decision: directs callers to execute key-only `seed-host-port/reconcile` custody reconciliation before retrying (`SW-03@v2`, `XA-04@v4`). Dependency: `OwnedSeedHostError::disposition`.
//!   Outcome: returns `OwnedSeedHostRecoveryAction::ReconcileInFlightCustody`.
//! - `BRANCH-RECOVERY-INSPECT-SETTLED`: Condition: `self.disposition() == SeedHostDisposition::SettledPostEffectFailure`.
//!   Decision: directs callers to inspect the settled local ciphertext index and idempotency outcome record rather than repeating a settled mutation (`SW-03@v2`, `XA-04@v4`). Dependency: `OwnedSeedHostError::disposition`.
//!   Outcome: returns `OwnedSeedHostRecoveryAction::InspectSettledCustodyState`.
//! - `BRANCH-RECOVERY-LOCAL-LEAF-AND-HASHING`: Condition: `self` is `LocalOutboardIntegrity`, `HashingDependency` with `ValueRefusal`, `HoldingPolicyConflict`, or `ScheduleOrPowerPaused`.
//!   Decision: directs callers to `InspectLocalOutboardAndRefetch` on local outboard or hashing value refusals (never skipping Merkle verification), `InspectCiphertextQuotaAndRetention` on holding-policy or quota conflicts, and `WaitForScheduleOrPowerWindow` on schedule/battery/metered pauses (`SW-03@v2`, `XA-04@v4`). Dependency: `HashingError::disposition` ([`hashing_port::error`]).
//!   Outcome: returns `InspectLocalOutboardAndRefetch`, `InspectCiphertextQuotaAndRetention`, or `WaitForScheduleOrPowerWindow`.
//! - `BRANCH-RECOVERY-DECLARATION-OR-RETRY`: Condition: `self` is `DeclarationInvariant`, an inner dependency with `ValueRefusal` (other than `HashingDependency`), or any `PreEffectFailure` variant other than `ScheduleOrPowerPaused`.
//!   Decision: directs callers to `CheckDeclarationOrAuthorityScope` on declaration invariants and non-hashing dependency `ValueRefusal`s, and to `RetryWithBoundedBackoff` on transient `PreEffectFailure`s (`SW-03@v2`, `XA-04@v4`). Dependency: `OwnedSeedHostError::disposition`.
//!   Outcome: returns `OwnedSeedHostRecoveryAction::CheckDeclarationOrAuthorityScope` or `OwnedSeedHostRecoveryAction::RetryWithBoundedBackoff`.
//!
//! Branches (`OwnedSeedHostError::into_unconsumed_single_use_ticket`, `split_unconsumed_single_use_ticket`, and `into_seed_host_error`):
//! - `BRANCH-EXTRACT-OR-SPLIT-SINGLE-USE-TICKET`: Condition: caller consumes `OwnedSeedHostError` via `into_unconsumed_single_use_ticket(self)` or `split_unconsumed_single_use_ticket(self)`.
//!   Decision: moves any held `Option<SeedHostSingleUseTicket>` out of `self` by value, leaving `error_without_ticket` with `unconsumed_single_use_ticket: None` and all inner dependency errors and metadata unchanged (`SW-03@v2`). Dependency: none.
//!   Outcome: returns `Option<SeedHostSingleUseTicket>` or `OwnedSeedHostErrorSplit { error_without_ticket, unconsumed_single_use_ticket }`.
//! - `BRANCH-INTO-SEED-HOST-ERROR-PRE-EFFECT`: Condition: `into_seed_host_error(self)` is called when `self.disposition().classify_phase()` yields `SeedHostDispositionPhase::PreEffect(pre_effect)`.
//!   Decision: splits `self` via `split_unconsumed_single_use_ticket(self)` into `(error_without_ticket, unconsumed_single_use_ticket)`, boxes `error_without_ticket` unchanged, and constructs `SeedHostError::new` via `SeedHostInfallibleCause::from_member_source` attributed to `SeedHostIdentifier::Owned` carrying `operation` and `unconsumed_single_use_ticket` with zero runtime validation (`SW-03@v2`, `XA-04@v4`). Dependency: `OwnedSeedHostError::split_unconsumed_single_use_ticket`, `OwnedSeedHostError::disposition`, `SeedHostDisposition::classify_phase` and `SeedHostError::new` from [`seed_host_port::error`].
//!   Outcome: returns `SeedHostError` preserving `&OwnedSeedHostError` via `downcast_member_source::<OwnedSeedHostError>()` and preserving any `SeedHostSingleUseTicket` for by-move recovery.
//! - `BRANCH-INTO-SEED-HOST-ERROR-POST-OR-IN-FLIGHT`: Condition: `into_seed_host_error(self)` is called when `self.disposition().classify_phase()` yields `SeedHostDispositionPhase::PostOrInFlight(post_or_in_flight)`.
//!   Decision: splits `self` via `split_unconsumed_single_use_ticket(self)` (guaranteed `None` by invariant), boxes `error_without_ticket` unchanged, and constructs `SeedHostError::new` via `SeedHostInfallibleCause::from_member_source` attributed to `SeedHostIdentifier::Owned` with zero single-use ticket (`SW-03@v2`, `XA-04@v4`). Dependency: `OwnedSeedHostError::split_unconsumed_single_use_ticket`, `OwnedSeedHostError::disposition`, `SeedHostDisposition::classify_phase` and `SeedHostError::new` from [`seed_host_port::error`].
//!   Outcome: returns `SeedHostError` preserving `&OwnedSeedHostError` via `downcast_member_source::<OwnedSeedHostError>()` with `has_unconsumed_single_use_ticket() == false`.
//!
//! Branches (`PartialEq::eq`, `Display::fmt`, and `std::error::Error::source` on `OwnedSeedHostError` and `OwnedSeedHostTicketAttachError`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `OwnedSeedHostError` (or `OwnedSeedHostTicketAttachError`) instances are compared via `PartialEq::eq`.
//!   Decision: compares `operation`, variant discriminant, closed identifiers, inner dependency errors via their `PartialEq` implementations, and `unconsumed_single_use_ticket` via constant-time `SeedHostSingleUseTicket::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `SeedHostSingleUseTicket::single_use_form_descriptor` outside test builds so production code never compares raw ticket bytes. Dependency: inner error `PartialEq` implementations across [`crate::declaration`], [`clock_port::error`], [`filesystem_port::error`], [`idempotency_store_port::error`], [`storage_port::error`], [`transport_port::error`], [`hashing_port::error`], and `SeedHostSingleUseTicket` from [`seed_host_port::declaration`].
//!   Outcome: returns deterministic equality boolean satisfying `Eq`.
//! - `BRANCH-ERROR-DISPLAY`: Condition: any `OwnedSeedHostError`, `OwnedSeedHostTicketAttachReason`, or `OwnedSeedHostTicketAttachError` variant is formatted via `std::fmt::Display::fmt`.
//!   Decision: writes secret-free diagnostics-only text naming `SeedHostIdentifier::Owned.name()`, `self.kind().name()`, `self.disposition().name()`, `self.recovery_action().name()`, optional `SeedHostOperationKind::name()`, variant-specific closed identifiers or numeric deadline ceiling, optional form-descriptor-only ticket metadata, and inner dependency `Display` text, with zero `Debug` formatting, zero raw secret or ticket bytes, and zero insecure bypass suggestions (`XA-04@v4`). Dependency: identifier `name()` accessors, `SeedHostIdentifier::name` and `SeedHostOperationKind::name` ([`seed_host_port::declaration`]), `SeedHostDisposition::name` ([`seed_host_port::error`]), inner operation/table `name()` accessors, and inner error `Display::fmt` implementations.
//!   Outcome: writes canonical diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DEPENDENCY`: Condition: `std::error::Error::source` is called on `DeclarationInvariant`, `ClockDependency`, `FilesystemDependency`, `IdempotencyStoreDependency`, `StorageDependency`, `TransportDependency`, or `HashingDependency`, or on `OwnedSeedHostTicketAttachError`.
//!   Decision: exposes the preserved inner error unchanged as `&(dyn std::error::Error + 'static)` (or `&self.reason` on `OwnedSeedHostTicketAttachError`) for standard error-chain traversal and downcasting (`XA-04@v4`). Dependency: none.
//!   Outcome: returns `Some(source)` referencing the unchanged inner error.
//! - `BRANCH-ERROR-SOURCE-LEAF-NONE`: Condition: `std::error::Error::source` is called on `LocalOutboardIntegrity`, `HoldingPolicyConflict`, `ScheduleOrPowerPaused`, `CallDeadlineExpired`, or `OwnedSeedHostTicketAttachReason`.
//!   Decision: confirms zero underlying `std::error::Error` object is retained on leaf failure variants and attachment reason values. Dependency: none.
//!   Outcome: returns `None`.

mod accessors;
mod classify;
mod error_fmt;
mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_behavior;

#[cfg(test)]
mod test_conversion_and_fmt;

pub use interface::{
    OwnedCallDeadlineExpiredErrorParams, OwnedClockDependencyErrorParams, OwnedDeadlinePhase,
    OwnedDeclarationInvariantErrorParams, OwnedFilesystemDependencyErrorParams,
    OwnedHashingDependencyErrorParams, OwnedHoldingPolicyConflictErrorParams,
    OwnedHoldingPolicyConflictReason, OwnedIdempotencyStoreDependencyErrorParams,
    OwnedLocalOutboardIntegrityErrorParams, OwnedOutboardFailureReason, OwnedPauseReason,
    OwnedScheduleOrPowerPausedErrorParams, OwnedSeedHostAttachTicketReturn, OwnedSeedHostError,
    OwnedSeedHostErrorSplit, OwnedSeedHostFailureKind, OwnedSeedHostRecoveryAction,
    OwnedSeedHostTicketAttachError, OwnedSeedHostTicketAttachErrorParts,
    OwnedSeedHostTicketAttachReason, OwnedStorageDependencyErrorParams,
    OwnedTransportDependencyErrorParams,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    OwnedCallDeadlineExpiredErrorParamsOverrides, OwnedClockDependencyErrorParamsOverrides,
    OwnedDeclarationInvariantErrorParamsOverrides, OwnedFilesystemDependencyErrorParamsOverrides,
    OwnedHashingDependencyErrorParamsOverrides, OwnedHoldingPolicyConflictErrorParamsOverrides,
    OwnedIdempotencyStoreDependencyErrorParamsOverrides,
    OwnedLocalOutboardIntegrityErrorParamsOverrides,
    OwnedScheduleOrPowerPausedErrorParamsOverrides, OwnedSeedHostErrorOverrides,
    OwnedSeedHostErrorSplitOverrides, OwnedSeedHostTicketAttachErrorOverrides,
    OwnedStorageDependencyErrorParamsOverrides, OwnedTransportDependencyErrorParamsOverrides,
    build_owned_call_deadline_expired_error_params, build_owned_clock_dependency_error_params,
    build_owned_declaration_invariant_error_params, build_owned_filesystem_dependency_error_params,
    build_owned_hashing_dependency_error_params, build_owned_holding_policy_conflict_error_params,
    build_owned_idempotency_store_dependency_error_params,
    build_owned_local_outboard_integrity_error_params,
    build_owned_schedule_or_power_paused_error_params, build_owned_seed_host_error,
    build_owned_seed_host_error_split, build_owned_seed_host_ticket_attach_error,
    build_owned_storage_dependency_error_params, build_owned_transport_dependency_error_params,
};

use seed_host_port::declaration::{SeedHostIdentifier, SeedHostSingleUseTicket};
use seed_host_port::error::{
    SeedHostDispositionCustody, SeedHostDispositionPhase, SeedHostError, SeedHostErrorParams,
    SeedHostInfallibleCause,
};

use interface::{
    OwnedDeadlinePhaseKind, OwnedSeedHostErrorDetail, OwnedSeedHostErrorRepr,
    OwnedSeedHostTicketAttachErrorRepr,
};

impl OwnedSeedHostError {
    /// Constructs a `DeclarationInvariant` error preserving `source` and any unconsumed ticket.
    #[must_use]
    pub fn from_declaration_error(params: OwnedDeclarationInvariantErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::DeclarationInvariant {
                    source: params.source,
                },
                unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
            }),
        }
    }

    /// Constructs a `ClockDependency` error preserving `source` unchanged.
    #[must_use]
    pub fn from_clock_error(params: OwnedClockDependencyErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::ClockDependency {
                    clock_operation: params.clock_operation,
                    source: params.source,
                },
                unconsumed_single_use_ticket: None,
            }),
        }
    }

    /// Constructs a `FilesystemDependency` error preserving `source` unchanged.
    #[must_use]
    pub fn from_filesystem_error(params: OwnedFilesystemDependencyErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::FilesystemDependency {
                    filesystem_operation: params.filesystem_operation,
                    source: params.source,
                },
                unconsumed_single_use_ticket: None,
            }),
        }
    }

    /// Constructs an `IdempotencyStoreDependency` error preserving `source` unchanged.
    #[must_use]
    pub fn from_idempotency_store_error(
        params: OwnedIdempotencyStoreDependencyErrorParams,
    ) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::IdempotencyStoreDependency {
                    store_operation: params.store_operation,
                    source: params.source,
                },
                unconsumed_single_use_ticket: None,
            }),
        }
    }

    /// Constructs a `StorageDependency` error preserving `source` unchanged.
    #[must_use]
    pub fn from_storage_error(params: OwnedStorageDependencyErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::StorageDependency {
                    storage_table: params.storage_table,
                    source: params.source,
                },
                unconsumed_single_use_ticket: None,
            }),
        }
    }

    /// Constructs a `TransportDependency` error preserving `source` unchanged.
    #[must_use]
    pub fn from_transport_error(params: OwnedTransportDependencyErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::TransportDependency {
                    transport_operation: params.transport_operation,
                    source: params.source,
                },
                unconsumed_single_use_ticket: None,
            }),
        }
    }

    /// Constructs a `HashingDependency` error preserving `source` unchanged.
    #[must_use]
    pub fn from_hashing_error(params: OwnedHashingDependencyErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::HashingDependency {
                    hashing_operation: params.hashing_operation,
                    source: params.source,
                },
                unconsumed_single_use_ticket: None,
            }),
        }
    }

    /// Constructs a `LocalOutboardIntegrity` leaf error preserving any unconsumed ticket.
    #[must_use]
    pub fn from_local_outboard_integrity(params: OwnedLocalOutboardIntegrityErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::LocalOutboardIntegrity {
                    reason: params.reason,
                },
                unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
            }),
        }
    }

    /// Constructs a `HoldingPolicyConflict` leaf error preserving any unconsumed ticket.
    #[must_use]
    pub fn from_holding_policy_conflict(params: OwnedHoldingPolicyConflictErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::HoldingPolicyConflict {
                    reason: params.reason,
                },
                unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
            }),
        }
    }

    /// Constructs a `ScheduleOrPowerPaused` leaf error preserving any unconsumed ticket.
    #[must_use]
    pub fn from_schedule_or_power_paused(params: OwnedScheduleOrPowerPausedErrorParams) -> Self {
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::ScheduleOrPowerPaused {
                    reason: params.reason,
                },
                unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
            }),
        }
    }

    /// Constructs a `CallDeadlineExpired` leaf error recording the configured deadline ceiling and phase.
    #[must_use]
    pub fn from_call_deadline_expired(params: OwnedCallDeadlineExpiredErrorParams) -> Self {
        let (phase_kind, unconsumed_single_use_ticket) = match params.phase {
            OwnedDeadlinePhase::PreEffect {
                unconsumed_single_use_ticket,
            } => (
                OwnedDeadlinePhaseKind::PreEffect,
                unconsumed_single_use_ticket,
            ),
            OwnedDeadlinePhase::AmbiguousInFlight => {
                (OwnedDeadlinePhaseKind::AmbiguousInFlight, None)
            }
        };
        Self {
            repr: Box::new(OwnedSeedHostErrorRepr {
                operation: params.operation,
                detail: OwnedSeedHostErrorDetail::CallDeadlineExpired {
                    deadline_millis: params.deadline_millis,
                    phase_kind,
                },
                unconsumed_single_use_ticket,
            }),
        }
    }

    /// Attaches an unconsumed [`SeedHostSingleUseTicket`] by move when `self.disposition().admits_single_use_recovery()` holds and no ticket is already attached.
    pub fn try_with_unconsumed_ticket(
        mut self,
        ticket: SeedHostSingleUseTicket,
    ) -> OwnedSeedHostAttachTicketReturn {
        let disposition = self.disposition();
        if !disposition.admits_single_use_recovery() {
            return Err(OwnedSeedHostTicketAttachError {
                repr: Box::new(OwnedSeedHostTicketAttachErrorRepr {
                    reason: OwnedSeedHostTicketAttachReason::DispositionForbidsSingleUseRecovery {
                        disposition,
                    },
                    error: self,
                    unconsumed_ticket: ticket,
                }),
            });
        }
        if self.repr.unconsumed_single_use_ticket.is_some() {
            return Err(OwnedSeedHostTicketAttachError {
                repr: Box::new(OwnedSeedHostTicketAttachErrorRepr {
                    reason: OwnedSeedHostTicketAttachReason::TicketAlreadyAttached,
                    error: self,
                    unconsumed_ticket: ticket,
                }),
            });
        }
        self.repr.unconsumed_single_use_ticket = Some(ticket);
        Ok(self)
    }

    /// Consumes `self` and extracts any held unconsumed [`SeedHostSingleUseTicket`] by move.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        self.repr.unconsumed_single_use_ticket
    }

    /// Consumes `self` and separates any held unconsumed [`SeedHostSingleUseTicket`] by move.
    #[must_use]
    pub fn split_unconsumed_single_use_ticket(mut self) -> OwnedSeedHostErrorSplit {
        let unconsumed_single_use_ticket = self.repr.unconsumed_single_use_ticket.take();
        OwnedSeedHostErrorSplit {
            error_without_ticket: self,
            unconsumed_single_use_ticket,
        }
    }

    /// Converts `self` into a concrete-independent [`SeedHostError`] preserving `&OwnedSeedHostError` for downcasting and lifting any unconsumed ticket onto the outer family error.
    #[must_use]
    pub fn into_seed_host_error(self) -> SeedHostError {
        let operation = self.operation();
        let phase = self.disposition().classify_phase();
        let split = self.split_unconsumed_single_use_ticket();
        let custody = match phase {
            SeedHostDispositionPhase::PreEffect(disposition) => {
                SeedHostDispositionCustody::PreEffect {
                    disposition,
                    unconsumed_single_use_ticket: split.unconsumed_single_use_ticket,
                }
            }
            SeedHostDispositionPhase::PostOrInFlight(disposition) => {
                SeedHostDispositionCustody::PostOrInFlight { disposition }
            }
        };
        SeedHostError::new(SeedHostErrorParams {
            operation,
            cause: SeedHostInfallibleCause::from_member_source(
                SeedHostIdentifier::Owned,
                split.error_without_ticket,
                custody,
            ),
        })
    }
}
