//! Concrete-independent `IpcDisposition`, `IpcRefusalDetail`, and uniquely owned thread-safe `IpcError` carrying opaque member sources, `XA-04` capability and safe-recovery classifications, `XA-09` supply-chain threat attributions, and pre-effect single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This folder sits directly above [`crate::declaration`] with zero concrete, adapter, or OS process-boundary dependencies and owns the concrete-independent failure representation shared across `ipc-port` (`port`, `call`, `port_substitute`), `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe`, `plan-orchestrator`, and local daemon shells.
//! Keeping adapter-specific Unix domain socket and Windows named pipe errors behind a uniquely owned opaque `Box<dyn std::error::Error + Send + Sync + 'static>` member source prevents vendor or OS transport types from leaking across the family port while preserving reference-based member-error downcasting for composition roots and adapter tests.
//! On live pre-effect failures (`ValueRefusal` and `PreEffectFailure`), `IpcError` retains unconsumed move-only boundary inputs (`IpcControlPrincipalProduct` holding optional memory-only `SecretWrapper` material from [`boundary_wrappers::secret_wrapper`] and `SingleUsePresenceNonce` holding `SingleUseWrapper` material from [`boundary_wrappers::single_use_wrapper`]) by move for caller and saga recovery, whereas post-custody failures and settled `ReplayedFailure` records (carrying data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`]) forbid unconsumed wrappers by construction.
//! Every `IpcError` deterministically identifies its failed capability (`IpcFailedCapability`), safe least-authority recovery action (`IpcRecoveryAction`, free of raw secret bytes and free of insecure bypass suggestions, `XA-04`), principal refusal context (`PrincipalId` and `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], `XA-01`, `XA-02`), and countered developer-machine supply-chain threat (`IpcSupplyChainThreatKind` from [`crate::declaration`], `XA-09`).
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `XA-04`
//! - `XA-09`
//!
//! Architectural surface and owned types:
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Type>AdmissionReturn` (`Result<<Type>, IpcErrorAdmissionError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` refused so zero-initialized or cleared memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Type>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `IpcErrorDomain` (`IpcErrorDomainAdmissionReturn`; `Domain` `"domain"` `1_u8`, `Disposition` `"disposition"` `2_u8`, `PreEffectDisposition` `"pre_effect_disposition"` `3_u8`, `PostCustodyDisposition` `"post_custody_disposition"` `4_u8`, `SettledFailureDisposition` `"settled_failure_disposition"` `5_u8`, `FailedCapability` `"failed_capability"` `6_u8`, `RecoveryAction` `"recovery_action"` `7_u8`, `ALL: [Self; 7]`) typing boundary admission errors without holding closed-set names as text.
//!   - `IpcDisposition` (`IpcDispositionAdmissionReturn`; `ValueRefusal` `"value_refusal"` `1_u8`, `PreEffectFailure` `"pre_effect_failure"` `2_u8`, `SettledPostEffectFailure` `"settled_post_effect_failure"` `3_u8`, `AmbiguousInFlightFailure` `"ambiguous_in_flight_failure"` `4_u8`, `ALL: [Self; 4]`) — concrete-independent family failure disposition exposing `const fn admits_input_recovery(self) -> bool`, `const fn into_narrowing(self) -> IpcDispositionNarrowing`, and `const fn into_replayed_narrowing(self) -> IpcReplayedDispositionNarrowing`.
//!   - `IpcPreEffectDisposition` (`IpcPreEffectDispositionAdmissionReturn`; `ValueRefusal` `"value_refusal"` `1_u8`, `PreEffectFailure` `"pre_effect_failure"` `2_u8`, `ALL: [Self; 2]`) — narrowed pre-effect subset admitting unconsumed move-only input recovery, exposing `const fn into_disposition(self) -> IpcDisposition`.
//!   - `IpcPostCustodyDisposition` (`IpcPostCustodyDispositionAdmissionReturn`; `SettledPostEffect` `"settled_post_effect"` `1_u8`, `AmbiguousInFlight` `"ambiguous_in_flight"` `2_u8`, `ALL: [Self; 2]`) — narrowed post-custody subset forbidding unconsumed single-use wrappers, exposing `const fn into_disposition(self) -> IpcDisposition` (`SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//!   - `IpcSettledFailureDisposition` (`IpcSettledFailureDispositionAdmissionReturn`; `ValueRefusal` `"value_refusal"` `1_u8`, `SettledPostEffect` `"settled_post_effect"` `2_u8`, `ALL: [Self; 2]`) — narrowed settled-failure subset admissible on durable `ReplayedFailure` records (excluding unsettled `AmbiguousInFlightFailure` and pre-store `PreEffectFailure`), exposing `const fn into_disposition(self) -> IpcDisposition`.
//!   - `IpcFailedCapability` (`IpcFailedCapabilityAdmissionReturn`; `FrameBoundaryValidation` `"frame_boundary_validation"` `1_u8`, `AdapterMemberSelection` `"adapter_member_selection"` `2_u8`, `ControlPrincipalAuthentication` `"control_principal_authentication"` `3_u8`, `CallerAuthorityIsolation` `"caller_authority_isolation"` `4_u8`, `InteractivePresenceConfirmation` `"interactive_presence_confirmation"` `5_u8`, `IdempotencyAndSingleUseCustody` `"idempotency_and_single_use_custody"` `6_u8`, `LocalIpcAdapterExecution` `"local_ipc_adapter_execution"` `7_u8`, `ALL: [Self; 7]`) — closed `XA-04` capability identifier reported on every IPC failure.
//!   - `IpcRecoveryAction` (`IpcRecoveryActionAdmissionReturn`; `SendValidBoundedIpcFrame` `"send_valid_bounded_ipc_frame"` `1_u8`, `SelectConfiguredPlatformIpcAdapter` `"select_configured_platform_ipc_adapter"` `2_u8`, `AuthenticateAsInstallingControlPrincipal` `"authenticate_as_installing_control_principal"` `3_u8`, `InvokePermittedOperationForCallerTier` `"invoke_permitted_operation_for_caller_tier"` `4_u8`, `ConfirmOnDaemonOwnedPresenceSurface` `"confirm_on_daemon_owned_presence_surface"` `5_u8`, `ReconcileOrIssueFreshIdempotencyKey` `"reconcile_or_issue_fresh_idempotency_key"` `6_u8`, `VerifyLocalDaemonEndpointAndRetry` `"verify_local_daemon_endpoint_and_retry"` `7_u8`, `ALL: [Self; 7]`) — closed `XA-04` safe recovery guidance containing zero insecure bypasses.
//! - Consuming disposition narrowing sums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and closed-set admission error:
//!   - `IpcDispositionNarrowing` (`PreEffect(IpcPreEffectDisposition)`, `PostCustody(IpcPostCustodyDisposition)`), partitioning `IpcDisposition` in one exhaustive consuming `match`.
//!   - `IpcReplayedDispositionNarrowing` (`SettledFailure(IpcSettledFailureDisposition)`, `NonReplayable(IpcDisposition)`), partitioning `IpcDisposition` into settled replayable failure dispositions versus unchanged non-replayable wider dispositions.
//!   - `IpcErrorAdmissionError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `IdentifierName { domain: IpcErrorDomain }`, `WireCode { domain: IpcErrorDomain, wire_code: u8 }`).
//! - Closed family-level refusal details (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, zero raw secret bytes, zero `Arc` or `Rc`, zero text identifiers):
//!   - `IpcLiveRefusalDetail` — narrowed non-replayed family-level refusal enum admissible on live pre-effect and post-custody refusals, exposing total infallible widening `into_refusal_detail(self) -> IpcRefusalDetail`, `failed_capability(&self) -> IpcFailedCapability`, `recovery_action(&self) -> IpcRecoveryAction`, and `countered_threat(&self) -> Option<IpcSupplyChainThreatKind>`:
//!     - Standard family-level dispatch, form, lease, fingerprint, and claim-once refusals: `ReceiptFormRefusal { expected_slot: IpcSlotIdentifier }`, `UnselectedIdentifier { identifier: IpcIdentifier }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!     - Pre-parse size-bound, queue-depth, and deadline refusals (`XA-01`, `XA-09`): `PreParseFrameBoundExceeded { direction: IpcFrameDirection, actual_bytes: u32, max_bound_bytes: u32 }`, `InboundQueueSaturated { max_queue_depth: u16 }`, and `DeadlineExceeded { deadline_millis: u64 }`.
//!     - Package-caller isolation and control-principal authentication refusals (`XA-01`, `XA-02`, `XA-04`, `XA-09`): `OperationNotPermitted { operation: IpcOperationIdentifier }`, `InsufficientCallerAuthority { operation: IpcOperationIdentifier, required_tier: IpcCallerAuthorityTier, actual_tier: IpcCallerAuthorityTier }`, `ControlPrincipalAuthenticationFailed { mechanism: IpcPrincipalAuthMechanism }`, `ControlTokenFormMismatch { expected_form: SecretFormDescriptor, actual_form: SecretFormDescriptor }` (over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]), `PrincipalIdentityMismatch { expected_principal: PrincipalId, actual_principal: PrincipalId }`, and `PrincipalFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }` (over `PrincipalId` and `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]).
//!     - Interactive `XA-02` local-presence confirmation refusals (`XA-01`, `XA-02`, `XA-09`): `PresenceNonceFormMismatch { expected_form: SingleUseFormDescriptor, actual_form: SingleUseFormDescriptor }` (over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]), `PresenceConfirmationRequired { operation: IpcOperationIdentifier }`, `PresenceConfirmationRejected { operation: IpcOperationIdentifier, surface: IpcPresenceConfirmationSurface }`, `PresenceConfirmationExpired { operation: IpcOperationIdentifier, expires_at_unix_millis: u64, observed_at_unix_millis: u64 }`, and `PresenceBindingMismatch { operation: IpcOperationIdentifier }`.
//!     - Boundary product conformance propagation (`XA-01`, `XA-02`, `XA-09`): `BoundaryDeclaration(IpcDeclarationError)` carrying `IpcDeclarationError` from [`crate::declaration`] intact.
//!   - `IpcRefusalDetail` — complete closed family-level refusal enum uniting every variant of `IpcLiveRefusalDetail` with `ReplayedFailure { outcome: ObservedSettlementOutcome }` (carrying data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] with zero stored error objects, zero error codes, and zero single-use wrappers), exposing `failed_capability(&self) -> IpcFailedCapability`, `recovery_action(&self) -> IpcRecoveryAction`, `countered_threat(&self) -> Option<IpcSupplyChainThreatKind>`, and consuming narrowing `into_narrowing(self) -> IpcRefusalDetailNarrowing`.
//!   - `IpcRefusalDetailNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`; `Live(IpcLiveRefusalDetail)`, `ReplayedFailure(ObservedSettlementOutcome)`), partitioning `IpcRefusalDetail` in one exhaustive consuming `match`.
//! - Move-only unconsumed boundary input custody, cause views, validation error, and thread-safe `IpcError` (`Send + Sync + 'static`, zero `Arc` or `Rc`, zero `Default` impls on production types):
//!   - `IpcUnconsumedInputs` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, holding `pub control_principal: Option<IpcControlPrincipalProduct>` and `pub presence_nonce: Option<SingleUsePresenceNonce>`):
//!     - Exposes `const fn empty() -> Self`, `const fn is_empty(&self) -> bool`, `control_principal_token_secret_form(&self) -> Option<SecretFormDescriptor>`, and `presence_nonce_single_use_form(&self) -> Option<SingleUseFormDescriptor>`.
//!     - Implements form-descriptor-only `Debug` and `Display` so raw `VerificationSecret` bytes and single-use nonce bytes never appear in diagnostics (`XA-04`), and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//!   - `OpaqueIpcMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`), `IpcErrorCauseParams` (`MemberSource { member_id: IpcIdentifier, source: OpaqueIpcMemberError }` and `RefusalDetail { member_id: Option<IpcIdentifier>, detail: IpcRefusalDetail }`), `IpcErrorCause` (`MemberSource { member_id: IpcIdentifier, source: OpaqueIpcMemberError }` and `RefusalDetail(IpcRefusalDetail)`), and borrowed two-arm view `IpcErrorCauseRef<'a>` (`MemberSource { member_id: IpcIdentifier, source: &'a (dyn std::error::Error + Send + Sync + 'static) }` and `RefusalDetail(&'a IpcRefusalDetail)`).
//!   - `IpcErrorValidationReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`; `UnconsumedInputsForbiddenForPostCustodyDisposition { disposition: IpcDisposition }`, `UnconsumedInputsForbiddenForReplayedFailure`, `InvalidDispositionForReplayedFailure { disposition: IpcDisposition }`) paired inside move-only `IpcErrorConstructionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Display`, `std::error::Error`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, boxing its private `unconsumed_inputs` inside `Box<IpcUnconsumedInputs>` below `clippy::result_large_err`, constructed via `IpcErrorConstructionError::new(params: IpcErrorConstructionErrorParams) -> Self` and exposing `const fn reason(&self) -> IpcErrorValidationReason`, `const fn unconsumed_inputs(&self) -> &IpcUnconsumedInputs`, and `into_unconsumed_inputs(self) -> IpcUnconsumedInputs`).
//!   - `IpcError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, boxing private `disposition: IpcDisposition`, `member_id: Option<IpcIdentifier>`, `cause: IpcErrorCause`, and `unconsumed_inputs: IpcUnconsumedInputs` inside private `Box<IpcErrorInner>` to stay pointer-sized below `clippy::result_large_err`):
//!     - Fallible boundary constructor `IpcError::try_new(params: IpcErrorConstructorParams) -> IpcErrorReturn` (`Result<IpcError, IpcErrorConstructionError>`).
//!     - Five disjoint exhaustive infallible constructors covering every valid `IpcError` state for production callers with zero runtime checks, `unwrap`, `expect`, or `panic!`:
//!       - `IpcError::from_pre_effect_member_source(params: PreEffectMemberSourceErrorParams) -> Self` (`disposition: IpcPreEffectDisposition`, `member_id: IpcIdentifier`, `source: OpaqueIpcMemberError`, `unconsumed_inputs: IpcUnconsumedInputs`).
//!       - `IpcError::from_post_custody_member_source(params: PostCustodyMemberSourceErrorParams) -> Self` (`disposition: IpcPostCustodyDisposition`, `member_id: IpcIdentifier`, `source: OpaqueIpcMemberError`).
//!       - `IpcError::from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self` (`disposition: IpcPreEffectDisposition`, `member_id: Option<IpcIdentifier>`, `refusal_detail: IpcLiveRefusalDetail`, `unconsumed_inputs: IpcUnconsumedInputs`).
//!       - `IpcError::from_post_custody_refusal(params: PostCustodyRefusalErrorParams) -> Self` (`disposition: IpcPostCustodyDisposition`, `member_id: Option<IpcIdentifier>`, `refusal_detail: IpcLiveRefusalDetail`).
//!       - `IpcError::from_replayed_failure(params: ReplayedFailureErrorParams) -> Self` (`disposition: IpcSettledFailureDisposition`, `member_id: Option<IpcIdentifier>`, `outcome: ObservedSettlementOutcome`).
//!     - Inspection, classification, opaque-source downcasting, and consuming recovery: `const fn disposition(&self) -> IpcDisposition`, `const fn member_id(&self) -> Option<IpcIdentifier>`, `cause(&self) -> IpcErrorCauseRef<'_>`, `refusal_detail(&self) -> Option<&IpcRefusalDetail>`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `failed_capability(&self) -> IpcFailedCapability`, `recovery_action(&self) -> IpcRecoveryAction`, `countered_threat(&self) -> Option<IpcSupplyChainThreatKind>`, `const fn unconsumed_inputs(&self) -> &IpcUnconsumedInputs`, `const fn has_unconsumed_inputs(&self) -> bool`, `into_unconsumed_inputs(self) -> IpcUnconsumedInputs`, and `into_parts(self) -> IpcErrorParts` (`IpcErrorParts { pub disposition: IpcDisposition, pub member_id: Option<IpcIdentifier>, pub cause: IpcErrorCause, pub unconsumed_inputs: IpcUnconsumedInputs }`).
//!     - Implements secret-safe `Display` and form-descriptor-only `Debug` (`XA-04`), `std::error::Error` (`source` returning `Some` for `MemberSource` and `RefusalDetail(BoundaryDeclaration)` and `None` otherwise), and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` over disposition, member identity, cause arm and refusal detail (ignoring opaque member-source payloads), and constant-time unconsumed-input equality.
//! - `#[cfg(any(test, feature = "test-support"))]` builders in `mock.rs` (zero enum builders on closed sets):
//!   - `SampleIpcMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding `pub member_id: IpcIdentifier` and `pub detail_code: u16`) with `SampleIpcMemberErrorOverrides` and `build_sample_ipc_member_error`.
//!   - Input, boundary-constructor, validation-error, and parts builders: `IpcUnconsumedInputsOverrides` and `build_ipc_unconsumed_inputs`, `IpcErrorConstructorParamsOverrides`, `build_ipc_error_constructor_params`, and `build_ipc_error`, `IpcErrorConstructionErrorParamsOverrides`, `build_ipc_error_construction_error_params`, and `build_ipc_error_construction_error`, and `IpcErrorPartsOverrides` and `build_ipc_error_parts`.
//!   - Infallible member-source, live-refusal, and replayed-failure builders: `PreEffectMemberSourceErrorParamsOverrides`, `build_pre_effect_member_source_error_params`, and `build_pre_effect_member_source_ipc_error`, `PostCustodyMemberSourceErrorParamsOverrides`, `build_post_custody_member_source_error_params`, and `build_post_custody_member_source_ipc_error`, `PreEffectRefusalErrorParamsOverrides`, `build_pre_effect_refusal_error_params`, and `build_pre_effect_refusal_ipc_error`, `PostCustodyRefusalErrorParamsOverrides`, `build_post_custody_refusal_error_params`, and `build_post_custody_refusal_ipc_error`, and `ReplayedFailureErrorParamsOverrides`, `build_replayed_failure_error_params`, and `build_replayed_failure_ipc_error`.
//!
//! Branches (closed-set identifiers and disposition narrowing sums canonical `Ord`, `ALL`, and `wire_code` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `IpcErrorDomain`, `IpcDisposition`, `IpcPreEffectDisposition`, `IpcPostCustodyDisposition`, `IpcSettledFailureDisposition`, `IpcFailedCapability`, and `IpcRecoveryAction`, together with `IpcDispositionNarrowing` (`PreEffect` and `PostCustody`) and `IpcReplayedDispositionNarrowing` (`SettledFailure` and `NonReplayable`) values, are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` and `wire_code` (`1_u8..=N_u8`) order and orders narrowing sum arms in declared variant then inner-field order.
//!   Dependency: `Ord::cmp` and each closed-set identifier's `wire_code`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders agree in strictly ascending order across all seven closed-set identifiers and both narrowing sums.
//!
//! Branches (closed-set identifier `name`, `wire_code`, `try_from_name` / `TryFrom<&str>`, and `try_from_wire_code` / `TryFrom<u8>` across `IpcErrorDomain`, `IpcDisposition`, `IpcPreEffectDisposition`, `IpcPostCustodyDisposition`, `IpcSettledFailureDisposition`, `IpcFailedCapability`, and `IpcRecoveryAction`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: `name(self)` and `wire_code(self)` are invoked on any variant of the seven closed-set identifiers.
//!   Decision: exhaustive `match` maps every variant to its distinct lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=N_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-NAME-VALID`: Condition: `try_from_name(name)` (or `TryFrom<&str>::try_from`) receives an exact canonical spelling matching a member of the target closed set.
//!   Decision: matches `name` against each member's declared canonical spelling and selects the matching variant.
//!   Dependency: each identifier's `try_from_name`.
//!   Outcome: returns `Ok(<Identifier>)` equal to the matching member.
//! - `BRANCH-IDENTIFIER-ADMIT-NAME-UNKNOWN`: Condition: `try_from_name(name)` (or `TryFrom<&str>::try_from`) receives empty, differently cased, whitespace-padded, or unrecognized text.
//!   Decision: refuses the untrusted boundary spelling fail-closed without allocating or echoing untrusted text.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcErrorAdmissionError::IdentifierName { domain })` for the target set's `IpcErrorDomain`.
//! - `BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-VALID`: Condition: `try_from_wire_code(wire_code)` (or `TryFrom<u8>::try_from`) receives a nonzero `wire_code` in `1_u8..=N_u8` matching a member of the target closed set.
//!   Decision: maps the nonzero wire code to its unique closed-set variant.
//!   Dependency: each identifier's `try_from_wire_code`.
//!   Outcome: returns `Ok(<Identifier>)` equal to the matching member.
//! - `BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-UNKNOWN`: Condition: `try_from_wire_code(wire_code)` (or `TryFrom<u8>::try_from`) receives `0_u8` or any `wire_code > N_u8`.
//!   Decision: refuses zeroed or unrecognized wire codes fail-closed at the boundary.
//!   Dependency: none.
//!   Outcome: returns `Err(IpcErrorAdmissionError::WireCode { domain, wire_code })`.
//!
//! Branches (`IpcDisposition::admits_input_recovery`, narrowed disposition widenings `into_disposition`, `IpcDisposition::into_narrowing`, and `IpcDisposition::into_replayed_narrowing`):
//! - `BRANCH-DISPOSITION-ADMITS-RECOVERY-PRE-EFFECT`: Condition: `IpcDisposition::admits_input_recovery` is evaluated on `ValueRefusal` or `PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-effect dispositions as eligible to return unconsumed move-only boundary inputs.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-REFUSES-RECOVERY-POST-CUSTODY`: Condition: `IpcDisposition::admits_input_recovery` is evaluated on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies post-custody and unsettled in-flight dispositions as ineligible for unconsumed single-use wrapper recovery.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-DISPOSITION-SUBSET-WIDEN`: Condition: `into_disposition(self)` is called on any `IpcPreEffectDisposition`, `IpcPostCustodyDisposition`, or `IpcSettledFailureDisposition` variant.
//!   Decision: exhaustive `match` widens each subset member into its corresponding `IpcDisposition` variant with zero runtime checks.
//!   Dependency: none.
//!   Outcome: returns the matching `IpcDisposition`.
//! - `BRANCH-DISPOSITION-NARROW-PRE-EFFECT`: Condition: `IpcDisposition::into_narrowing(self)` is called on `ValueRefusal` or `PreEffectFailure`.
//!   Decision: single exhaustive consuming `match` maps `ValueRefusal` to `IpcPreEffectDisposition::ValueRefusal` and `PreEffectFailure` to `IpcPreEffectDisposition::PreEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition)`.
//! - `BRANCH-DISPOSITION-NARROW-POST-CUSTODY`: Condition: `IpcDisposition::into_narrowing(self)` is called on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!   Decision: single exhaustive consuming `match` maps `SettledPostEffectFailure` to `IpcPostCustodyDisposition::SettledPostEffect` and `AmbiguousInFlightFailure` to `IpcPostCustodyDisposition::AmbiguousInFlight`.
//!   Dependency: none.
//!   Outcome: returns `IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition)`.
//! - `BRANCH-DISPOSITION-REPLAYED-NARROW-SETTLED`: Condition: `IpcDisposition::into_replayed_narrowing(self)` is called on `ValueRefusal` or `SettledPostEffectFailure`.
//!   Decision: single exhaustive consuming `match` maps `ValueRefusal` to `IpcSettledFailureDisposition::ValueRefusal` and `SettledPostEffectFailure` to `IpcSettledFailureDisposition::SettledPostEffect`.
//!   Dependency: none.
//!   Outcome: returns `IpcReplayedDispositionNarrowing::SettledFailure(IpcSettledFailureDisposition)`.
//! - `BRANCH-DISPOSITION-REPLAYED-NARROW-NON-REPLAYABLE`: Condition: `IpcDisposition::into_replayed_narrowing(self)` is called on `PreEffectFailure` or `AmbiguousInFlightFailure`.
//!   Decision: single exhaustive consuming `match` preserves the unchanged wider `IpcDisposition` as inadmissible for settled `ReplayedFailure` records.
//!   Dependency: none.
//!   Outcome: returns `IpcReplayedDispositionNarrowing::NonReplayable(self)`.
//!
//! Branches (`IpcLiveRefusalDetail::into_refusal_detail` and `IpcRefusalDetail::into_narrowing`):
//! - `BRANCH-LIVE-REFUSAL-WIDEN`: Condition: `IpcLiveRefusalDetail::into_refusal_detail(self)` is invoked on any live refusal variant.
//!   Decision: exhaustive consuming `match` maps each live refusal variant into its identical `IpcRefusalDetail` variant.
//!   Dependency: none.
//!   Outcome: returns the corresponding non-replayed `IpcRefusalDetail`.
//! - `BRANCH-REFUSAL-DETAIL-NARROW-LIVE`: Condition: `IpcRefusalDetail::into_narrowing(self)` is invoked on any variant other than `ReplayedFailure`.
//!   Decision: single exhaustive consuming `match` maps the non-replayed variant into `IpcLiveRefusalDetail`.
//!   Dependency: none.
//!   Outcome: returns `IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail)`.
//! - `BRANCH-REFUSAL-DETAIL-NARROW-REPLAYED`: Condition: `IpcRefusalDetail::into_narrowing(self)` is invoked on `IpcRefusalDetail::ReplayedFailure { outcome }`.
//!   Decision: single exhaustive consuming `match` extracts `outcome: ObservedSettlementOutcome` without re-validation.
//!   Dependency: none.
//!   Outcome: returns `IpcRefusalDetailNarrowing::ReplayedFailure(outcome)`.
//!
//! Branches (`IpcLiveRefusalDetail`, `IpcRefusalDetail`, and `IpcError` `failed_capability`, `recovery_action`, and `countered_threat` classifications):
//! - `BRANCH-CLASSIFY-FRAME-BOUNDARY`: Condition: refusal detail is `ReceiptFormRefusal`, `PreParseFrameBoundExceeded`, `InboundQueueSaturated`, or `BoundaryDeclaration` over frame-boundary `IpcDeclarationError` variants:
//!   wire-decoding, frame-bound, queue-depth, endpoint-label, and request-deadline variants (`UnknownIdentifierName`, `UnknownWireCode`, `EmptyEncodedBytes`, `UnsupportedEncodingVersion`, `TruncatedEncoding`, `TrailingBytes`, `InvalidBooleanFlag`, `EmptyFrame`, `FrameBoundOutOfRange`, `InboundQueueDepthOutOfRange`, `FrameSizeExceedsPreParseBound`, `PayloadBodyExceedsCeiling`, `EmptyEndpointLabel`, `EndpointLabelExceedsMaximum`, `InvalidEndpointLabelByte`, `EndpointLabelTraversalRefused`, `RequestDeadlineOutOfRange`);
//!   or receipt-form, frame-direction, digest-context, arithmetic, plan-parameter, static-declaration, `SecretWrapper`, and `DeploymentIdentity` variants (`ReceiptFormMismatch`, `FrameDirectionMismatch`, `DigestContextExceedsMaximum`, `ArithmeticOverflow`, `EmptyOperationSet`, `MissingPresenceSurfaceForEscalation`, `UnexpectedPresenceSurfaceWithoutEscalation`, `MissingPresenceTtlForEscalation`, `UnexpectedPresenceTtlWithoutEscalation`, `EmptyDeclarationSet`, `OutboundFrameFormMustBeOutbound`, `MissingRequiredCrossSlotRelation`, `InvalidInheritanceRule`, `MissingCounteredThreat`, `IrreversibleEffectForbiddenOnIpc`, `RuntimeRefusalRequiredOnIpc`, `RefusalCannotFollowNonExistentEffect`, `SecretWrapper`, `DeploymentIdentity`).
//!   Decision: exhaustive `match` classifies untrusted frame, form, and boundary-parameter violations under frame-boundary validation countering `UntrustedFrameAbuse`.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::FrameBoundaryValidation`, `recovery_action` returns `IpcRecoveryAction::SendValidBoundedIpcFrame`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)`.
//! - `BRANCH-CLASSIFY-MEMBER-SELECTION`: Condition: refusal detail is `UnselectedIdentifier { .. }`.
//!   Decision: exhaustive `match` classifies missing `IpcIdentifier` wiring as an adapter-selection configuration refusal with no external supply-chain threat attribution.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::AdapterMemberSelection`, `recovery_action` returns `IpcRecoveryAction::SelectConfiguredPlatformIpcAdapter`, and `countered_threat` returns `None`.
//! - `BRANCH-CLASSIFY-PRINCIPAL-AUTH`: Condition: refusal detail is `ControlPrincipalAuthenticationFailed`, `ControlTokenFormMismatch`, `PrincipalIdentityMismatch`, `PrincipalFormMismatch`, or `BoundaryDeclaration` over control-token, auth-mechanism, or principal-binding variants (`ControlTokenMaterialKindInvalid`, `ControlTokenLengthOutOfRange`, `AuthMechanismMismatch`, `AuthMechanismRefusesAuthorityTier`, `UnexpectedPrincipalForPackageCaller`, `MissingPrincipalForControlCaller`, `PrincipalFormMismatch`, `UnexpectedAuthTokenForMechanism`, `MissingAuthTokenForTokenFile`, `AuthTokenFormMismatch`).
//!   Decision: exhaustive `match` classifies installing-user credential and principal-identity mismatches under control-principal authentication countering `LocalPrivilegeEscalation`.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::ControlPrincipalAuthentication`, `recovery_action` returns `IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation)`.
//! - `BRANCH-CLASSIFY-CALLER-ISOLATION-LOCAL-PRIVILEGE`: Condition: refusal detail is `OperationNotPermitted { operation }` where `operation.required_authority_tier() == IpcCallerAuthorityTier::ControlPrincipal`, `InsufficientCallerAuthority { actual_tier: IpcCallerAuthorityTier::AnyLocalCaller, .. }`, or `BoundaryDeclaration` over `AuthorityTierExceedsFormMaximum { max_tier: IpcCallerAuthorityTier::AnyLocalCaller, .. }` or `OperationExceedsAuthorityTier { actual_tier: IpcCallerAuthorityTier::AnyLocalCaller, .. }`.
//!   Decision: exhaustive `match` classifies unauthenticated package-caller attempts to invoke control or presence-protected operations as caller-authority isolation countering `LocalPrivilegeEscalation`.
//!   Dependency: `IpcOperationIdentifier::required_authority_tier` and `IpcOperationIdentifier::requires_local_presence`.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::CallerAuthorityIsolation`, `recovery_action` returns `IpcRecoveryAction::InvokePermittedOperationForCallerTier`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation)`.
//! - `BRANCH-CLASSIFY-CALLER-ISOLATION-SAME-USER`: Condition: refusal detail is `OperationNotPermitted { operation }` where `operation.requires_local_presence()` is `true`, `InsufficientCallerAuthority { actual_tier, required_tier, .. }` where `actual_tier != IpcCallerAuthorityTier::AnyLocalCaller` (including `actual_tier == IpcCallerAuthorityTier::ControlPrincipal` against `required_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`), or `BoundaryDeclaration` over `AuthorityTierExceedsFormMaximum { max_tier, .. }` where `max_tier != IpcCallerAuthorityTier::AnyLocalCaller` or `OperationExceedsAuthorityTier { actual_tier, .. }` where `actual_tier != IpcCallerAuthorityTier::AnyLocalCaller`.
//!   Decision: exhaustive `match` classifies unconfirmed same-user control-principal escalation attempts toward presence-protected operations under caller-authority isolation countering `SameUserProcessEscalation`.
//!   Dependency: `IpcOperationIdentifier::requires_local_presence`.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::CallerAuthorityIsolation`, `recovery_action` returns `IpcRecoveryAction::InvokePermittedOperationForCallerTier`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::SameUserProcessEscalation)`.
//! - `BRANCH-CLASSIFY-CALLER-ISOLATION-UNTRUSTED-FRAME`: Condition: refusal detail is `OperationNotPermitted { operation }` where `operation.required_authority_tier() == IpcCallerAuthorityTier::AnyLocalCaller`.
//!   Decision: exhaustive `match` classifies disallowed package-tier operations on a restricted endpoint plan under caller-authority isolation countering `UntrustedFrameAbuse`.
//!   Dependency: `IpcOperationIdentifier::required_authority_tier` and `IpcOperationIdentifier::requires_local_presence`.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::CallerAuthorityIsolation`, `recovery_action` returns `IpcRecoveryAction::InvokePermittedOperationForCallerTier`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)`.
//! - `BRANCH-CLASSIFY-PRESENCE-SAME-USER`: Condition: refusal detail is `PresenceConfirmationRequired { .. }` or `PresenceConfirmationRejected { .. }`.
//!   Decision: exhaustive `match` classifies missing or interactively declined `XA-02` confirmation on a daemon-owned prompt under interactive presence confirmation countering `SameUserProcessEscalation`.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::InteractivePresenceConfirmation`, `recovery_action` returns `IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::SameUserProcessEscalation)`.
//! - `BRANCH-CLASSIFY-PRESENCE-REPLAY-OR-FORGERY`: Condition: refusal detail is `PresenceNonceFormMismatch`, `PresenceConfirmationExpired`, `PresenceBindingMismatch`, or `BoundaryDeclaration` over presence-nonce, presence-receipt, consent-trace, or `SingleUseWrapper` variants (`PresenceNonceLengthOutOfRange`, `PresenceTtlOutOfRange`, `OperationDoesNotRequireLocalPresence`, `PresenceSurfaceMismatch`, `ZeroPresenceNonce`, `ZeroNonceDigest`, `ZeroTimestamp`, `PresenceExpiryNotAfterIssue`, `PresenceLifetimeExceedsFormTtl`, `ConsentTraceNotRecorded`, `PresenceNonceCommitModeRefused`, `SingleUseWrapper`).
//!   Decision: exhaustive `match` classifies stale, malformed, mismatched, untraced, or replayed `XA-02` presence artifacts under interactive presence confirmation countering `PresenceReplayOrForgery`.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::InteractivePresenceConfirmation`, `recovery_action` returns `IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery)`.
//! - `BRANCH-CLASSIFY-IDEMPOTENCY-UNTRUSTED-FRAME`: Condition: refusal detail is `KeyPayloadMismatch` or `BoundaryDeclaration` over correlation or idempotency-key variants (`ZeroCorrelationId`, `IdempotencyKeyNotPermittedForAnyLocalCaller`, `IdempotencyKeyPolicyMismatch`, `MissingIdempotencyKeyForMutatingOperation`, `UnexpectedIdempotencyKeyForReadOnlyOperation`, `IdempotencyKeyCorrelationMismatch`, `IdempotencyPrimitive`).
//!   Decision: exhaustive `match` classifies mutated or malformed mutation idempotency bindings under idempotency and single-use custody countering `UntrustedFrameAbuse`.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::IdempotencyAndSingleUseCustody`, `recovery_action` returns `IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)`.
//! - `BRANCH-CLASSIFY-IDEMPOTENCY-REPLAY-OR-LEASE`: Condition: refusal detail is `ReplayedFailure { .. }` or `LiveLeaseConflict`.
//!   Decision: exhaustive `match` classifies settled failure replays and active lease contention under idempotency and single-use custody with `None` threat attribution.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::IdempotencyAndSingleUseCustody`, `recovery_action` returns `IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey`, and `countered_threat` returns `None`.
//! - `BRANCH-CLASSIFY-CLAIM-ONCE-REPLAY`: Condition: refusal detail is `AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` classifies repeated claim attempts on a consumed single-use output under idempotency and single-use custody countering `PresenceReplayOrForgery`.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::IdempotencyAndSingleUseCustody`, `recovery_action` returns `IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery)`.
//! - `BRANCH-CLASSIFY-ADAPTER-EXECUTION`: Condition: refusal detail is `DeadlineExceeded { .. }` or `IpcError` carries `IpcErrorCause::MemberSource { .. }`.
//!   Decision: exhaustive `match` classifies bounded process-boundary request timeouts and opaque platform socket/pipe adapter errors under local IPC adapter execution with `None` threat attribution.
//!   Dependency: none.
//!   Outcome: `failed_capability` returns `IpcFailedCapability::LocalIpcAdapterExecution`, `recovery_action` returns `IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry`, and `countered_threat` returns `None`.
//!
//! Branches (`IpcUnconsumedInputs` construction, emptiness check, form-descriptor inspection, and metadata-only formatting):
//! - `BRANCH-UNCONSUMED-INPUTS-EMPTY`: Condition: `IpcUnconsumedInputs::empty()` is constructed or `is_empty(&self)` is evaluated when `control_principal.is_none()` and `presence_nonce.is_none()`.
//!   Decision: verifies both optional move-only boundary product slots are `None`.
//!   Dependency: none.
//!   Outcome: `is_empty()` returns `true`.
//! - `BRANCH-UNCONSUMED-INPUTS-PRESENT`: Condition: `is_empty(&self)` is evaluated when `control_principal` is `Some(_)` or `presence_nonce` is `Some(_)`.
//!   Decision: detects at least one unconsumed move-only boundary product held in custody.
//!   Dependency: none.
//!   Outcome: `is_empty()` returns `false`.
//! - `BRANCH-UNCONSUMED-INPUTS-SECRET-FORM-PRESENT`: Condition: `control_principal_token_secret_form(&self)` is called when `control_principal` holds a `ControlPrincipalTokenFile` product.
//!   Decision: borrows `control_principal` and extracts `token_secret_form()` from its `IpcControlPrincipalFormDescriptor` without touching raw `VerificationSecret` bytes.
//!   Dependency: `IpcControlPrincipalProduct::form_descriptor` and `IpcControlPrincipalFormDescriptor::token_secret_form`.
//!   Outcome: returns `Some(SecretFormDescriptor)`.
//! - `BRANCH-UNCONSUMED-INPUTS-SECRET-FORM-ABSENT`: Condition: `control_principal_token_secret_form(&self)` is called when `control_principal` is `None` or holds `PackageCallerOnly` or `ControlPrincipalPeerCreds`.
//!   Decision: borrows `control_principal` (if present) and observes no attached `SecretFormDescriptor`.
//!   Dependency: `IpcControlPrincipalProduct::form_descriptor` and `IpcControlPrincipalFormDescriptor::token_secret_form`.
//!   Outcome: returns `None`.
//! - `BRANCH-UNCONSUMED-INPUTS-SINGLE-USE-FORM-PRESENT`: Condition: `presence_nonce_single_use_form(&self)` is called when `presence_nonce` is `Some(_)`.
//!   Decision: borrows `presence_nonce` and reads its `SingleUseFormDescriptor` without consuming the single-use wrapper or exposing nonce bytes.
//!   Dependency: `SingleUsePresenceNonce::single_use_form_descriptor`.
//!   Outcome: returns `Some(SingleUseFormDescriptor)`.
//! - `BRANCH-UNCONSUMED-INPUTS-SINGLE-USE-FORM-ABSENT`: Condition: `presence_nonce_single_use_form(&self)` is called when `presence_nonce` is `None`.
//!   Decision: observes no pending single-use presence nonce in `self`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-UNCONSUMED-INPUTS-METADATA-ONLY-FORMAT`: Condition: `IpcUnconsumedInputs` is formatted through `std::fmt::Debug` or `std::fmt::Display` (and compared under `#[cfg(any(test, feature = "test-support"))]` `PartialEq`).
//!   Decision: renders only `IpcControlPrincipalFormDescriptor` (or `"none"`) and `IpcPresenceNonceFormDescriptor` (or `"none"`) with zero raw secret or single-use byte exposure, and under test configuration compares both slots via their constant-time `PartialEq` implementations.
//!   Dependency: `IpcControlPrincipalProduct::form_descriptor` and `SingleUsePresenceNonce::form_descriptor`.
//!   Outcome: writes the secret-free form-descriptor summary (or returns deterministic constant-time slot equality under test configuration).
//!
//! Branches (`IpcError::try_new` and `IpcErrorConstructionError`):
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-INPUTS`: Condition: `!params.disposition.admits_input_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses pairing unconsumed pre-effect wrappers with a post-custody or in-flight disposition and moves `params.unconsumed_inputs` into `IpcErrorConstructionError`.
//!   Dependency: `IpcDisposition::admits_input_recovery`, `IpcUnconsumedInputs::is_empty`, and `IpcErrorConstructionError::new`.
//!   Outcome: returns `Err(IpcErrorConstructionError)` with `reason() == IpcErrorValidationReason::UnconsumedInputsForbiddenForPostCustodyDisposition { disposition: params.disposition }` and recoverable `unconsumed_inputs`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-WITH-UNCONSUMED-INPUTS`: Condition: `params.disposition.admits_input_recovery()`, `params.cause` is `IpcErrorCauseParams::RefusalDetail { detail: IpcRefusalDetail::ReplayedFailure { .. }, .. }`, and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: enforces that `ReplayedFailure` carries zero single-use or secret-wrapped inputs (already returned on the initial refusal) and moves `params.unconsumed_inputs` into `IpcErrorConstructionError`.
//!   Dependency: `IpcDisposition::admits_input_recovery`, `IpcUnconsumedInputs::is_empty`, and `IpcErrorConstructionError::new`.
//!   Outcome: returns `Err(IpcErrorConstructionError)` with `reason() == IpcErrorValidationReason::UnconsumedInputsForbiddenForReplayedFailure` and recoverable `unconsumed_inputs`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-INVALID-DISPOSITION`: Condition: `params.unconsumed_inputs.is_empty()`, `params.cause` is `IpcErrorCauseParams::RefusalDetail { detail: IpcRefusalDetail::ReplayedFailure { .. }, .. }`, and `params.disposition.into_replayed_narrowing()` yields `IpcReplayedDispositionNarrowing::NonReplayable(disposition)` (`PreEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: refuses pairing a settled `ObservedSettlementOutcome` replay record with a pre-store or unsettled in-flight disposition.
//!   Dependency: `IpcDisposition::into_replayed_narrowing` and `IpcErrorConstructionError::new`.
//!   Outcome: returns `Err(IpcErrorConstructionError)` with `reason() == IpcErrorValidationReason::InvalidDispositionForReplayedFailure { disposition }` and empty `unconsumed_inputs`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: `params` satisfies disposition, cause, and unconsumed-input invariants (pre-effect member source or live refusal with arbitrary `unconsumed_inputs`, post-custody member source or live refusal with empty `unconsumed_inputs`, or settled `ValueRefusal` / `SettledPostEffectFailure` `ReplayedFailure` with empty `unconsumed_inputs`).
//!   Decision: admits `params` and stores `disposition`, `member_id`, `cause`, and `unconsumed_inputs` in private `IpcError` fields.
//!   Dependency: none.
//!   Outcome: returns `Ok(IpcError)`.
//! - `BRANCH-CONSTRUCTION-ERROR-RECOVERY`: Condition: `IpcErrorConstructionError` is inspected via `reason()`, `unconsumed_inputs()`, `Display`, `Debug`, or `std::error::Error::source`, or consumed via `into_unconsumed_inputs(self)`.
//!   Decision: exposes `IpcErrorValidationReason`, formats form-descriptor-only unconsumed-input metadata (`source()` returning `None`), and extracts `IpcUnconsumedInputs` by move.
//!   Dependency: `IpcUnconsumedInputs` metadata formatting.
//!   Outcome: returns the validation reason, secret-free diagnostic text, `None` error source, or moved `IpcUnconsumedInputs`.
//!
//! Branches (`IpcError` infallible constructors):
//! - `BRANCH-FROM-PRE-EFFECT-MEMBER-SOURCE`: Condition: `IpcError::from_pre_effect_member_source(params)` is invoked with `IpcPreEffectDisposition`, `IpcIdentifier`, `OpaqueIpcMemberError`, and `IpcUnconsumedInputs`.
//!   Decision: maps `params.disposition.into_disposition()`, `Some(params.member_id)`, `IpcErrorCause::MemberSource { member_id: params.member_id, source: params.source }`, and `params.unconsumed_inputs` directly into `IpcError` with zero runtime checks.
//!   Dependency: `IpcPreEffectDisposition::into_disposition`.
//!   Outcome: returns `IpcError` carrying the opaque member source and unconsumed pre-effect inputs.
//! - `BRANCH-FROM-POST-CUSTODY-MEMBER-SOURCE`: Condition: `IpcError::from_post_custody_member_source(params)` is invoked with `IpcPostCustodyDisposition`, `IpcIdentifier`, and `OpaqueIpcMemberError`.
//!   Decision: maps `params.disposition.into_disposition()`, `Some(params.member_id)`, `IpcErrorCause::MemberSource { member_id: params.member_id, source: params.source }`, and `IpcUnconsumedInputs::empty()` into `IpcError` with zero runtime checks.
//!   Dependency: `IpcPostCustodyDisposition::into_disposition` and `IpcUnconsumedInputs::empty`.
//!   Outcome: returns `IpcError` carrying the opaque member source and empty `unconsumed_inputs`.
//! - `BRANCH-FROM-PRE-EFFECT-REFUSAL`: Condition: `IpcError::from_pre_effect_refusal(params)` is invoked with `IpcPreEffectDisposition`, `Option<IpcIdentifier>`, `IpcLiveRefusalDetail`, and `IpcUnconsumedInputs`.
//!   Decision: maps `params.disposition.into_disposition()`, `params.member_id`, `IpcErrorCause::RefusalDetail(params.refusal_detail.into_refusal_detail())`, and `params.unconsumed_inputs` into `IpcError` with zero runtime checks.
//!   Dependency: `IpcPreEffectDisposition::into_disposition` and `IpcLiveRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `IpcError` carrying the live family-level refusal detail and unconsumed pre-effect inputs.
//! - `BRANCH-FROM-POST-CUSTODY-REFUSAL`: Condition: `IpcError::from_post_custody_refusal(params)` is invoked with `IpcPostCustodyDisposition`, `Option<IpcIdentifier>`, and `IpcLiveRefusalDetail`.
//!   Decision: maps `params.disposition.into_disposition()`, `params.member_id`, `IpcErrorCause::RefusalDetail(params.refusal_detail.into_refusal_detail())`, and `IpcUnconsumedInputs::empty()` into `IpcError` with zero runtime checks.
//!   Dependency: `IpcPostCustodyDisposition::into_disposition`, `IpcLiveRefusalDetail::into_refusal_detail`, and `IpcUnconsumedInputs::empty`.
//!   Outcome: returns `IpcError` carrying the live family-level refusal detail and empty `unconsumed_inputs`.
//! - `BRANCH-FROM-REPLAYED-FAILURE`: Condition: `IpcError::from_replayed_failure(params)` is invoked with `IpcSettledFailureDisposition`, `Option<IpcIdentifier>`, and `ObservedSettlementOutcome`.
//!   Decision: maps `params.disposition.into_disposition()`, `params.member_id`, `IpcErrorCause::RefusalDetail(IpcRefusalDetail::ReplayedFailure { outcome: params.outcome })`, and `IpcUnconsumedInputs::empty()` into `IpcError` with zero runtime checks.
//!   Dependency: `IpcSettledFailureDisposition::into_disposition` and `IpcUnconsumedInputs::empty`.
//!   Outcome: returns `IpcError` carrying the data-only `ReplayedFailure` outcome record and empty `unconsumed_inputs`.
//!
//! Branches (`IpcError` inspection, opaque-source downcasting, `std::error::Error::source`, and consuming input recovery):
//! - `BRANCH-INSPECT-MEMBER-SOURCE-CAUSE`: Condition: `disposition()`, `member_id()`, `cause()`, `member_source()`, and `refusal_detail()` are called on an `IpcError` holding `IpcErrorCause::MemberSource { member_id, source }`.
//!   Decision: borrows the `MemberSource` arm without downcasting or cloning the opaque error.
//!   Dependency: none.
//!   Outcome: returns `disposition`, `Some(member_id)`, `IpcErrorCauseRef::MemberSource { member_id, source: source.as_ref() }`, `Some(source.as_ref())`, and `None` for `refusal_detail()`.
//! - `BRANCH-INSPECT-REFUSAL-DETAIL-CAUSE`: Condition: `disposition()`, `member_id()`, `cause()`, `member_source()`, and `refusal_detail()` are called on an `IpcError` holding `IpcErrorCause::RefusalDetail(detail)`.
//!   Decision: borrows the `RefusalDetail` arm and optional `member_id`.
//!   Dependency: none.
//!   Outcome: returns `disposition`, `member_id`, `IpcErrorCauseRef::RefusalDetail(detail)`, `None` for `member_source()`, and `Some(detail)` for `refusal_detail()`.
//! - `BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH`: Condition: `downcast_member_source::<E>(&self)` is called on an `IpcError` holding `IpcErrorCause::MemberSource` whose boxed concrete error has static type `E`.
//!   Decision: delegates reference downcasting through `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref::<E>`.
//!   Dependency: `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref`.
//!   Outcome: returns `Some(&E)` referencing the intact member error.
//! - `BRANCH-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL`: Condition: `downcast_member_source::<E>(&self)` is called when `IpcError` holds a `MemberSource` of a different concrete type or holds `IpcErrorCause::RefusalDetail` (including `BoundaryDeclaration`).
//!   Decision: rejects mismatched concrete downcasts and never conflates family-level `BoundaryDeclaration` refusals with adapter member sources.
//!   Dependency: `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-STD-ERROR-SOURCE-MEMBER`: Condition: `std::error::Error::source(&self)` is called on an `IpcError` holding `IpcErrorCause::MemberSource { source, .. }`.
//!   Decision: exposes the boxed member error as `&'a (dyn std::error::Error + 'static)`.
//!   Dependency: none.
//!   Outcome: returns `Some(source.as_ref())`.
//! - `BRANCH-STD-ERROR-SOURCE-DECLARATION`: Condition: `std::error::Error::source(&self)` is called on an `IpcError` holding `IpcErrorCause::RefusalDetail(IpcRefusalDetail::BoundaryDeclaration(declaration_error))`.
//!   Decision: exposes `declaration_error` as `&'a (dyn std::error::Error + 'static)` so callers traversing standard error chains reach `IpcDeclarationError` and its upstream wrapper/product source.
//!   Dependency: none.
//!   Outcome: returns `Some(declaration_error)`.
//! - `BRANCH-STD-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source(&self)` is called on an `IpcError` holding any `IpcRefusalDetail` variant other than `BoundaryDeclaration`.
//!   Decision: reports no lower-level `std::error::Error` cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-EXTRACT-UNCONSUMED-INPUTS`: Condition: `unconsumed_inputs(&self)` / `has_unconsumed_inputs(&self)` are called by shared reference, or `into_unconsumed_inputs(self)` / `into_parts(self)` consume `IpcError` by value.
//!   Decision: borrows `unconsumed_inputs` without moving, or decomposes `IpcError` by move returning `IpcUnconsumedInputs` (alone or inside `IpcErrorParts`) without cloning or dropping single-use custody.
//!   Dependency: `IpcUnconsumedInputs::is_empty`.
//!   Outcome: returns `&IpcUnconsumedInputs` / `bool`, or moves `IpcUnconsumedInputs` / `IpcErrorParts` intact to the caller.
//!
//! Branches (`IpcError`, `IpcRefusalDetail`, `IpcLiveRefusalDetail`, and `IpcErrorAdmissionError` `Display`, `Debug`, and test-configuration outer equality):
//! - `BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-SAFE`: Condition: `IpcError`, `IpcRefusalDetail`, `IpcLiveRefusalDetail`, or `IpcErrorAdmissionError` is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: formats canonical identifier spellings (`disposition`, optional `member_id`, `failed_capability`, safe `recovery_action`, optional `countered_threat`), non-secret refusal metadata, and form-descriptor-only unconsumed-input summaries without emitting raw secret bytes or suggesting insecure bypasses (`XA-04`).
//!   Dependency: closed-set `name` methods and `IpcUnconsumedInputs` metadata formatting.
//!   Outcome: writes deterministic, secret-free, actionable `XA-04` diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-OUTER-EQUALITY-MEMBER-SOURCE`: Condition: two `IpcError` (or `IpcErrorParts`) instances are compared with `==` under `#[cfg(any(test, feature = "test-support"))]` when at least one carries `MemberSource`.
//!   Decision: compares `disposition`, `member_id`, cause-arm identity (`MemberSource` matches `MemberSource` regardless of opaque `Box<dyn std::error::Error + Send + Sync + 'static>` payload and never matches `RefusalDetail`), and constant-time `unconsumed_inputs` equality.
//!   Dependency: `IpcUnconsumedInputs::eq`.
//!   Outcome: returns `true` when `disposition`, `member_id`, `MemberSource` arm membership, and `unconsumed_inputs` all match, and `false` otherwise.
//! - `BRANCH-OUTER-EQUALITY-REFUSAL-DETAIL`: Condition: two `IpcError` (or `IpcErrorParts`) instances both carrying `RefusalDetail` are compared with `==` under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: compares `disposition`, `member_id`, full `IpcRefusalDetail` structural equality, and constant-time `unconsumed_inputs` equality.
//!   Dependency: `IpcRefusalDetail::eq` and `IpcUnconsumedInputs::eq`.
//!   Outcome: returns `true` when `disposition`, `member_id`, `IpcRefusalDetail`, and `unconsumed_inputs` all match, and `false` otherwise.

mod classification;
mod diagnostics_and_equality;
#[cfg(any(test, feature = "test-support"))]
mod equality;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_classification;
#[cfg(test)]
mod test_construction_and_recovery;
#[cfg(test)]
mod test_diagnostics_and_equality;
mod unconsumed_and_validation;

use std::error::Error;

use crate::declaration::{IpcIdentifier, IpcSupplyChainThreatKind};

use self::classification::{ADAPTER_EXECUTION_CLASS, classify_refusal_detail};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::SampleIpcMemberError;
pub use self::interface::{
    IpcDisposition, IpcDispositionAdmissionReturn, IpcDispositionNarrowing, IpcError,
    IpcErrorAdmissionError, IpcErrorCause, IpcErrorCauseParams, IpcErrorCauseRef,
    IpcErrorConstructionError, IpcErrorConstructionErrorParams, IpcErrorConstructorParams,
    IpcErrorDomain, IpcErrorDomainAdmissionReturn, IpcErrorParts, IpcErrorReturn,
    IpcErrorValidationReason, IpcFailedCapability, IpcFailedCapabilityAdmissionReturn,
    IpcLiveRefusalDetail, IpcPostCustodyDisposition, IpcPostCustodyDispositionAdmissionReturn,
    IpcPreEffectDisposition, IpcPreEffectDispositionAdmissionReturn, IpcRecoveryAction,
    IpcRecoveryActionAdmissionReturn, IpcRefusalDetail, IpcRefusalDetailNarrowing,
    IpcReplayedDispositionNarrowing, IpcSettledFailureDisposition,
    IpcSettledFailureDispositionAdmissionReturn, IpcUnconsumedInputs, OpaqueIpcMemberError,
    PostCustodyMemberSourceErrorParams, PostCustodyRefusalErrorParams,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};
use self::interface_error::IpcErrorInner;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IpcErrorConstructionErrorParamsOverrides, IpcErrorConstructorParamsOverrides,
    IpcErrorPartsOverrides, IpcUnconsumedInputsOverrides,
    PostCustodyMemberSourceErrorParamsOverrides, PostCustodyRefusalErrorParamsOverrides,
    PreEffectMemberSourceErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SampleIpcMemberErrorOverrides, build_ipc_error,
    build_ipc_error_construction_error, build_ipc_error_construction_error_params,
    build_ipc_error_constructor_params, build_ipc_error_parts, build_ipc_unconsumed_inputs,
    build_post_custody_member_source_error_params, build_post_custody_member_source_ipc_error,
    build_post_custody_refusal_error_params, build_post_custody_refusal_ipc_error,
    build_pre_effect_member_source_error_params, build_pre_effect_member_source_ipc_error,
    build_pre_effect_refusal_error_params, build_pre_effect_refusal_ipc_error,
    build_replayed_failure_error_params, build_replayed_failure_ipc_error,
    build_sample_ipc_member_error,
};

impl IpcError {
    /// Returns the concrete-independent [`IpcDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> IpcDisposition {
        self.inner.disposition
    }

    /// Returns the optional [`IpcIdentifier`] attributed to this failure.
    #[must_use]
    pub const fn member_id(&self) -> Option<IpcIdentifier> {
        self.inner.member_id
    }

    /// Returns a borrowed two-arm [`IpcErrorCauseRef`] view over this error's cause.
    #[must_use]
    pub fn cause(&self) -> IpcErrorCauseRef<'_> {
        match &self.inner.cause {
            IpcErrorCause::MemberSource { member_id, source } => IpcErrorCauseRef::MemberSource {
                member_id: *member_id,
                source: source.as_ref(),
            },
            IpcErrorCause::RefusalDetail(detail) => IpcErrorCauseRef::RefusalDetail(detail),
        }
    }

    /// Borrows the closed [`IpcRefusalDetail`] when this failure originated in a family refusal, or `None` on opaque member sources.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&IpcRefusalDetail> {
        match &self.inner.cause {
            IpcErrorCause::MemberSource { .. } => None,
            IpcErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the opaque thread-safe member error source on `MemberSource`, or `None` on family refusals.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.inner.cause {
            IpcErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            IpcErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Reference-downcasts an opaque `MemberSource` to concrete error type `E`, returning `None` on type mismatch or `RefusalDetail` causes.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.member_source()
            .and_then(<dyn Error + Send + Sync + 'static>::downcast_ref::<E>)
    }

    /// Deterministically identifies the failed `XA-04` capability for this IPC error.
    #[must_use]
    pub fn failed_capability(&self) -> IpcFailedCapability {
        match &self.inner.cause {
            IpcErrorCause::MemberSource { .. } => ADAPTER_EXECUTION_CLASS.failed_capability,
            IpcErrorCause::RefusalDetail(detail) => {
                classify_refusal_detail(detail).failed_capability
            }
        }
    }

    /// Deterministically identifies the safe least-authority `XA-04` recovery action for this IPC error.
    #[must_use]
    pub fn recovery_action(&self) -> IpcRecoveryAction {
        match &self.inner.cause {
            IpcErrorCause::MemberSource { .. } => ADAPTER_EXECUTION_CLASS.recovery_action,
            IpcErrorCause::RefusalDetail(detail) => classify_refusal_detail(detail).recovery_action,
        }
    }

    /// Deterministically identifies the countered `XA-09` supply-chain threat surface, if any.
    #[must_use]
    pub fn countered_threat(&self) -> Option<IpcSupplyChainThreatKind> {
        match &self.inner.cause {
            IpcErrorCause::MemberSource { .. } => ADAPTER_EXECUTION_CLASS.countered_threat,
            IpcErrorCause::RefusalDetail(detail) => {
                classify_refusal_detail(detail).countered_threat
            }
        }
    }

    /// Borrows the move-only [`IpcUnconsumedInputs`] container without moving or consuming it.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &IpcUnconsumedInputs {
        &self.inner.unconsumed_inputs
    }

    /// Returns `true` when this error holds at least one unconsumed move-only boundary input for recovery.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        !self.inner.unconsumed_inputs.is_empty()
    }

    /// Consumes `self` by value and moves out [`IpcUnconsumedInputs`] intact for caller or saga recovery.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> IpcUnconsumedInputs {
        self.inner.unconsumed_inputs
    }

    /// Consumes `self` by value and decomposes it into owned [`IpcErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> IpcErrorParts {
        let IpcErrorInner {
            disposition,
            member_id,
            cause,
            unconsumed_inputs,
        } = *self.inner;
        IpcErrorParts {
            disposition,
            member_id,
            cause,
            unconsumed_inputs,
        }
    }
}
