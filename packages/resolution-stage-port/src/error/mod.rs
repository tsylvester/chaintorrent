//! Concrete-independent `ResolutionStageDisposition`, `ResolutionStageRefusalDetail`, and thread-safe `ResolutionStageError` carrying opaque member sources and returning unconsumed single-use resolution inputs by move on pre-effect refusal (`PR-03`, `PR-06` to `PR-12`, `SI-20`, `XA-04`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This folder of the irreversible write-path in-process `resolution-stage-port` family package owns the single family error surface shared across `resolution-stage-port` (`port`, `call`, and `reconcile`), resolution stage concretes, `plan-orchestrator`, and driving composition roots, with zero concrete-specific variants, zero `Arc` or `Rc` sharing, zero raw secret material in diagnostics or stored records, and zero leaked concrete, adapter, algebraic, or vendor types.
//!
//! Requirements:
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `PR-10`
//! - `PR-11`
//! - `PR-12`
//! - `SI-20`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across any closed enum, zero production `Default` implementations, checked integer arithmetic on every production length or count check, and zero wildcard match arms over closed sets):
//! - Bound constant reused alongside [`crate::declaration`] operational bounds (`MIN_HEDGE_DELAY_MILLIS`, `MAX_HEDGE_DELAY_MILLIS`, `MIN_GRANT_WAIT_BUDGET_MILLIS`, `MAX_GRANT_WAIT_BUDGET_MILLIS`, `MAX_GRANT_REQUEST_BATCH_SIZE`, and `MAX_COMPETING_ROOTS_REPORTED`):
//!   - `MIN_COMPETING_ROOTS_REPORTED` (`2_usize`), requiring at least two distinct competing alias roots in a `PR-09` competing-roots failure so a single root is unrepresentable as a competing-root ambiguity.
//! - Closed concrete-independent domain, disposition, capability, recovery, refusal-kind, and narrowed domain-rejection identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` (`1_u8..=N_u8`, reserving `0_u8` so zero-initialized memory never aliases a valid variant) order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (`TryFrom<u8>`, `Result<Self, ResolutionStageErrorValidationError>`):
//!   - `ResolutionStageErrorDomain` (`Domain`, `Disposition`, `FailedCapability`, `RecoveryAction`, `RefusalDetailKind`, `CiphertextSource`, `DefaultHedgedOperation`, `GrantRequestRefusal`, `UnreadyProbeStatus`; spellings `"domain"`, `"disposition"`, `"failed_capability"`, `"recovery_action"`, `"refusal_detail_kind"`, `"ciphertext_source"`, `"default_hedged_operation"`, `"grant_request_refusal"`, `"unready_probe_status"`; wire codes `1_u8..=9_u8`; return `ResolutionStageErrorDomainAdmissionReturn`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `ResolutionStageDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 4]`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; wire codes `1_u8..=4_u8`; return `ResolutionStageDispositionAdmissionReturn`), exposing `const fn permits_single_use_recovery(self) -> bool` returning `true` solely on `ValueRefusal` and `PreEffectFailure` so unconsumed single-use inputs return by move only when no irreversible effect entered in-flight custody or settled (`XA-04`).
//!   - `ResolutionFailedCapability` (`FamilyDispatch`, `ReceiptValidation`, `PlaintextCasLookup`, `CiphertextAuthorization`, `HedgedSourceResolution`, `UpstreamIngestServe`, `OutagePackumentSynthesis`, `GrantRequestBatching`, `SetMatchPrefetch`, `IndependenceHealthProbe`, `CacheOnlyIsolation`; canonical snake-case spellings; wire codes `1_u8..=11_u8`; return `ResolutionFailedCapabilityAdmissionReturn`) identifying the concrete-independent resolution capability that failed without naming any concrete or adapter (`XA-04`, `PR-03`, `PR-06` to `PR-12`, `SI-20`).
//!   - `ResolutionRecoveryAction` (`AlignPlanDeclarationAndRetry`, `KeepRequestPendingAndAwaitAcquisition`, `VerifyPlaintextCasLocally`, `CompleteAuthenticatedDecryptionWorkflow`, `ServeVerifiedUpstreamWithoutBlocking`, `SupplyClientIntegrityEvidenceForAlias`, `WaitForKeyRegistrationOrChainAvailability`, `ConfirmPricedEntitlementExplicitly`, `RefetchMatchingParameterSetDeployment`, `RespectPrefetchLimitsAndRetryLater`, `RestoreEndpointHealthOrSwitchMode`, `ReconcileLeaseFencedResolutionEffect`, `InspectMemberDiagnosticsAndEscalate`; canonical snake-case spellings; wire codes `1_u8..=13_u8`; return `ResolutionRecoveryActionAdmissionReturn`), exposing total `const fn guidance_message(self) -> &'static str` emitting a concrete-independent, secret-free, actionable safe recovery instruction that never suggests skipping integrity verification, decryption authorization, `SET_MATCH`, or `SI-20` isolation (`XA-04`).
//!   - `ResolutionStageRefusalDetailKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `CrossSlotRelationViolation`, `AllSourcesExhausted`, `SourceOrderViolation`, `PlaintextCasIsolationViolation`, `PlaintextIntegrityMismatch`, `CiphertextAuthorizationRequired`, `UpstreamServeBlockedByBackgroundWork`, `CompetingAliasRootsUnresolved`, `GrantRequestAssetRefused`, `DeadDeploymentRootDetected`, `PrefetchDeferredByConstraint`, `SetMatchDeploymentMismatch`, `IndependenceEvaluationIncomplete`, `HealthProbeComponentUnready`, `CacheOnlyModeViolation`; canonical snake-case spellings; wire codes `1_u8..=21_u8`; return `ResolutionStageRefusalDetailKindAdmissionReturn`) classifying every closed family-level refusal detail arm for validation errors without carrying heap-owned refusal payloads.
//!   - `CiphertextSourceStage` (`LocalCiphertextHeldCredential`, `SwarmCiphertextHeldCredential`, `SwarmCiphertextBoundedWaitGrant`; canonical snake-case spellings matching `ResolutionSourceStage`; wire codes `1_u8..=3_u8`; return `CiphertextSourceStageAdmissionReturn`), exposing total `const fn into_source_stage(self) -> ResolutionSourceStage` and fallible `try_from_source_stage(stage: ResolutionSourceStage) -> CiphertextSourceStageReturn` (`Result<CiphertextSourceStage, ResolutionStageErrorValidationError>`) refusing `LocalPlaintextCas` and `IngestSource` so non-ciphertext stages remain unrepresentable in `PR-07` decryption-authorization refusals.
//!   - `DefaultHedgedOnlyOperation` (`SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, `PrefetchSetMatch`; canonical snake-case spellings matching `ResolutionStageOperationKind`; wire codes `1_u8..=3_u8`; return `DefaultHedgedOnlyOperationAdmissionReturn`), exposing total `const fn into_operation_kind(self) -> ResolutionStageOperationKind` and fallible `try_from_operation_kind(operation_kind: ResolutionStageOperationKind) -> DefaultHedgedOnlyOperationReturn` (`Result<DefaultHedgedOnlyOperation, ResolutionStageErrorValidationError>`) refusing `ResolvePackage` and `EvaluateIndependenceHealth` so cache-only-admitted operations remain unrepresentable in `SI-20` forbidden-operation refusals.
//!   - `GrantRequestRefusalReason` (`QueuedBehindKeyRegistration`, `QueuedInfrastructureUnavailable`, `SkippedAlreadyHeld`, `SkippedAbsentFromLedger`, `WithdrawnDeadDeploymentRoot`, `RoutedExplicitPublisherPolicy`, `PricedNoticeOnlyNoTransaction`; canonical snake-case spellings matching `GrantRequestAssetDisposition`; wire codes `1_u8..=7_u8`; return `GrantRequestRefusalReasonAdmissionReturn`), exposing total `const fn into_asset_disposition(self) -> GrantRequestAssetDisposition` and fallible `try_from_asset_disposition(disposition: GrantRequestAssetDisposition) -> GrantRequestRefusalReasonReturn` (`Result<GrantRequestRefusalReason, ResolutionStageErrorValidationError>`) refusing `EligibleBatchedFree` so an eligible free asset remains unrepresentable inside a `PR-10` grant-request refusal.
//!   - `UnreadyHealthProbeStatus` (`EndpointNonfunctional`, `ProbeDeadlineExceeded`, `SkippedCacheOnlyBypass`; spellings `"endpoint_nonfunctional"`, `"probe_deadline_exceeded"`, `"skipped_cache_only_bypass"`; wire codes `1_u8..=3_u8`; return `UnreadyHealthProbeStatusAdmissionReturn`), exposing total `const fn into_probe_status(self) -> ActiveHealthProbeStatus` and fallible `try_from_probe_status(status: ActiveHealthProbeStatus) -> UnreadyHealthProbeStatusReturn` (`Result<UnreadyHealthProbeStatus, ResolutionStageErrorValidationError>`) refusing `ReadyActiveProbePassed` so a passing active readiness probe remains unrepresentable in a component-unready refusal (`PR-12`, `SI-20`).
//! - Validated bounded diagnostic reports and closed concrete-independent family refusal detail:
//!   - `SourceExhaustionReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PR-03`, `SI-20`): holds private `operating_mode: ResolutionOperatingMode`, `last_attempted_stage: ResolutionSourceStage`, `hedge_delay_millis: u64`, `bounded_grant_wait_millis: Option<u64>`, `request_left_pending: bool`, and `acquisition_running: bool`.
//!     Constructed exclusively via `SourceExhaustionReport::try_new(params: SourceExhaustionReportParams) -> SourceExhaustionReportReturn` (`Result<SourceExhaustionReport, ResolutionStageErrorValidationError>`) enforcing `MIN_HEDGE_DELAY_MILLIS <= hedge_delay_millis <= MAX_HEDGE_DELAY_MILLIS`, enforcing in `CacheOnly` that `last_attempted_stage == IngestSource`, `bounded_grant_wait_millis.is_none()`, `request_left_pending == false`, and `acquisition_running == false` (`SI-20`), and enforcing in `DefaultHedged` that `last_attempted_stage == SwarmCiphertextBoundedWaitGrant`, `bounded_grant_wait_millis` is `Some(wait)` within `MIN_GRANT_WAIT_BUDGET_MILLIS..=MAX_GRANT_WAIT_BUDGET_MILLIS`, `request_left_pending == true`, and `acquisition_running == true` (`PR-03`).
//!     Exposes `operating_mode`, `last_attempted_stage`, `hedge_delay_millis`, `bounded_grant_wait_millis`, `request_left_pending`, and `acquisition_running`.
//!   - `CompetingRootsReport` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PR-09`): holds private ordered `competing_roots: Vec<CtMerkle512Root>` over [`protocol_products::merkle_commitment`] (ordered by alias presentation order).
//!     Constructed exclusively via `CompetingRootsReport::try_new(params: CompetingRootsReportParams) -> CompetingRootsReportReturn` (`Result<CompetingRootsReport, ResolutionStageErrorValidationError>`) enforcing `MIN_COMPETING_ROOTS_REPORTED <= competing_roots.len() <= usize::from(MAX_COMPETING_ROOTS_REPORTED)` (`2..=32`) and pairwise distinct roots checked via `BTreeSet<CtMerkle512Root>`, exposing `competing_roots(&self) -> &[CtMerkle512Root]` and `count(&self) -> usize`.
//!   - `SetMatchMismatchReport` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `PR-11`): holds private `asset_root: CtMerkle512Root` ([`protocol_products::merkle_commitment`]) and `held_deployment_id: DeploymentId`, `held_parameter_set: ParameterSetDigest`, and `granted_parameter_set: ParameterSetDigest` ([`protocol_products::deployment_identity`]).
//!     Constructed exclusively via `SetMatchMismatchReport::try_new(params: SetMatchMismatchReportParams) -> SetMatchMismatchReportReturn` (`Result<SetMatchMismatchReport, ResolutionStageErrorValidationError>`) enforcing `held_parameter_set != granted_parameter_set`, exposing `asset_root`, `held_deployment_id`, `held_parameter_set`, and `granted_parameter_set`.
//!   - `ResolutionStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`): concrete-independent family-level refusal cause exposing `const fn kind(&self) -> ResolutionStageRefusalDetailKind` and `const fn admits_disposition(&self, disposition: ResolutionStageDisposition) -> bool`:
//!     - Standard family refusals: `ReceiptFormRefusal { expected_slot: ResolutionStageInputSlot }`, `UnselectedIdentifier { identifier: ResolutionStageIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` over `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] carrying data-only settlement facts with zero stored errors or error codes, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!     - Resolution-order, CAS-isolation, integrity, ciphertext-authorization, and upstream-serve refusals (`PR-03`, `PR-06` to `PR-08`, `SI-20`): `CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation }`, `AllSourcesExhausted { report: SourceExhaustionReport }`, `SourceOrderViolation { operating_mode: ResolutionOperatingMode, offending_stage: ResolutionSourceStage }`, `PlaintextCasIsolationViolation { asset_root: CtMerkle512Root }`, `PlaintextIntegrityMismatch { asset_root: CtMerkle512Root, source_stage: ResolutionSourceStage }`, `CiphertextAuthorizationRequired { asset_root: CtMerkle512Root, source_stage: CiphertextSourceStage }`, and `UpstreamServeBlockedByBackgroundWork { asset_root: CtMerkle512Root }`.
//!     - Outage-packument, grant-request-batch, and `SET_MATCH` prefetch refusals (`PR-03`, `PR-09` to `PR-11`, `SI-20`): `CompetingAliasRootsUnresolved { report: CompetingRootsReport }`, `GrantRequestAssetRefused { asset_root: CtMerkle512Root, reason: GrantRequestRefusalReason }`, `DeadDeploymentRootDetected { asset_root: CtMerkle512Root, deployment_id: DeploymentId }`, `PrefetchDeferredByConstraint { asset_root: CtMerkle512Root, constraint: PrefetchDeferralConstraint }`, and `SetMatchDeploymentMismatch { report: SetMatchMismatchReport }`.
//!     - Independence-health and cache-only-isolation refusals (`PR-12`, `SI-20`): `IndependenceEvaluationIncomplete { asset_root: CtMerkle512Root, pending_reason: IndependencePendingReason }`, `HealthProbeComponentUnready { component: HealthProbeComponent, status: UnreadyHealthProbeStatus }`, and `CacheOnlyModeViolation { forbidden_operation: DefaultHedgedOnlyOperation }`.
//! - Thread-safe, uniquely owned, move-only family error `ResolutionStageError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `Display`, `std::error::Error`, `PartialEq`, `Eq`; zero `Arc`/`Rc`, zero concrete variants, zero raw secret bytes in `Debug`/`Display`):
//!   - Holds private `disposition: ResolutionStageDisposition`, `operating_mode: ResolutionOperatingMode`, `operation_kind: ResolutionStageOperationKind`, `failed_capability: ResolutionFailedCapability`, `recovery_action: ResolutionRecoveryAction`, private two-arm cause (`Refusal(ResolutionStageRefusalDetail)` or uniquely owned opaque `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)`), and move-only `unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs` from [`crate::declaration`] (bounded per bucket to `usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)` from [`crate::declaration`]).
//!   - Constructed exclusively via `ResolutionStageError::try_from_refusal(params: ResolutionStageRefusalErrorParams) -> ResolutionStageErrorBuildReturn` and `ResolutionStageError::try_from_member_source(params: ResolutionStageMemberErrorParams) -> ResolutionStageErrorBuildReturn` (`Result<ResolutionStageError, ResolutionStageErrorBuildError>`), where `ResolutionStageRefusalErrorParams` and `ResolutionStageMemberErrorParams` are move-only (`!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`).
//!   - Exposes `disposition`, `operating_mode`, `operation_kind`, `failed_capability`, `recovery_action`, `refusal_detail(&self) -> Option<&ResolutionStageRefusalDetail>`, `has_member_source(&self) -> bool`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + Send + Sync + 'static>(&self) -> Option<&E>`, `has_unconsumed_single_use_inputs(&self) -> bool`, `unconsumed_signed_intent_count(&self) -> usize`, `unconsumed_extra_single_use_count(&self) -> usize`, `unconsumed_single_use_inputs(&self) -> &ResolutionStageUnconsumedSingleUseInputs`, and consuming by-value move extractor `into_unconsumed_single_use_inputs(self) -> ResolutionStageUnconsumedSingleUseInputs`.
//!   - Implements `std::error::Error::source` returning `Some(source.as_ref())` on `MemberSource` and `None` on `Refusal`, implements unconditional outer `PartialEq`/`Eq` over `disposition`, `operating_mode`, `operation_kind`, `failed_capability`, `recovery_action`, cause arm (`Refusal(a) == Refusal(b)` or both `MemberSource`, ignoring opaque member-source identity), and `(unconsumed_signed_intent_count, unconsumed_extra_single_use_count)` (tests additionally downcast member sources and extract `into_unconsumed_single_use_inputs()` for `test-support` constant-time wrapper equality on `ResolutionStageUnconsumedSingleUseInputs`), and renders `disposition`, `operating_mode`, `operation_kind`, `failed_capability`, `recovery_action` with `guidance_message`, cause summary, and form-descriptor-only single-use metadata in `Display` and `Debug` (`XA-04`).
//! - Validation and move-preserving construction errors (`Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free):
//!   - `ResolutionStageErrorValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`):
//!     - Boundary identifier and narrowed-enum refusal variants: `UnknownIdentifierName { domain: ResolutionStageErrorDomain, unrecognized_name: String }`, `UnknownWireCode { domain: ResolutionStageErrorDomain, wire_code: u8 }`, `NonCiphertextSourceStage { stage: ResolutionSourceStage }`, `OperationAdmittedInCacheOnly { operation_kind: ResolutionStageOperationKind }`, `EligibleGrantAssetNotRefused`, and `ReadyProbeStatusNotAFailure`.
//!     - Diagnostic-report invariant variants: `HedgeDelayOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `GrantWaitBudgetOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `InvalidSourceExhaustionState { operating_mode: ResolutionOperatingMode }`, `CompetingRootsCountOutOfBounds { actual_count: usize, min_count: usize, max_count: usize }`, `DuplicateCompetingRoot`, and `IdenticalParameterSetsNotAMismatch`.
//!     - Family-error construction invariant variants: `IncompatibleDispositionForRefusalDetail { disposition: ResolutionStageDisposition, detail_kind: ResolutionStageRefusalDetailKind }`, `SingleUseInputsForbiddenForDispositionOrDetail { disposition: ResolutionStageDisposition, detail_kind: Option<ResolutionStageRefusalDetailKind> }`, and `SingleUseInputCountExceedsMaximum { actual_signed_intent_count: usize, actual_extra_single_use_count: usize, max_count: usize }`.
//!   - `ResolutionStageErrorBuildError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error` with `source()` returning `Some(&self.reason)`, unconditional `PartialEq` and `Eq` over `reason`, `has_returned_source()`, `unconsumed_signed_intent_count()`, and `unconsumed_extra_single_use_count()`): holds private `reason: ResolutionStageErrorValidationError`, `unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs`, and `returned_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>`.
//!     Exposes `reason`, `unconsumed_single_use_inputs`, `unconsumed_signed_intent_count`, `unconsumed_extra_single_use_count`, `has_returned_source`, `downcast_returned_source<E: std::error::Error + Send + Sync + 'static>(&self) -> Option<&E>`, `into_unconsumed_single_use_inputs(self) -> ResolutionStageUnconsumedSingleUseInputs`, and `into_parts(self) -> ResolutionStageErrorBuildErrorParts` (named struct `{ pub reason, pub unconsumed_single_use_inputs, pub returned_source }`, zero unnamed tuples) so a refused error construction never drops moved single-use inputs or opaque member sources (`XA-04`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `<Type>Overrides` and `build_<type>` builders (reusing upstream builders from [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`], with zero enum builders for closed enums and zero concrete or adapter fixture types):
//!   - Diagnostic-report builders: `SourceExhaustionReportParams`, `SourceExhaustionReport`, `CompetingRootsReportParams`, `CompetingRootsReport`, `SetMatchMismatchReportParams`, and `SetMatchMismatchReport`.
//!   - Family-error and build-error builders: `ResolutionStageRefusalErrorParams`, `ResolutionStageMemberErrorParams` (taking handed `Box<dyn std::error::Error + Send + Sync + 'static>` ahead of `overrides`), `ResolutionStageError` (via `build_resolution_stage_refusal_error` and `build_resolution_stage_member_error` taking handed `Box<dyn std::error::Error + Send + Sync + 'static>` ahead of `overrides`), `ResolutionStageErrorBuildErrorParts`, and `ResolutionStageErrorBuildError`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering across `ResolutionStageErrorDomain`, `ResolutionStageDisposition`, `ResolutionFailedCapability`, `ResolutionRecoveryAction`, `ResolutionStageRefusalDetailKind`, `CiphertextSourceStage`, `DefaultHedgedOnlyOperation`, `GrantRequestRefusalReason`, and `UnreadyHealthProbeStatus`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier enum in this folder is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed identifier variant in strictly ascending `ALL` and nonzero `wire_code` (`1_u8..=N_u8`) order without hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (`name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across all closed identifier enums):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved against zero-initialized memory).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier enum's `ALL` slice.
//!   Decision: total spelling comparison over `ALL` locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier enum's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals a declared nonzero `u8` code in the target identifier enum's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or outside the target identifier enum's declared wire codes.
//!   Decision: boundary wire-code admission fails closed on unrecognized code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ResolutionStageDisposition::permits_single_use_recovery`):
//! - `BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY`: Condition: `self` equals `ResolutionStageDisposition::ValueRefusal` or `ResolutionStageDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` admits move recovery of unconsumed single-use inputs because no irreversible effect entered in-flight custody or settled (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`: Condition: `self` equals `ResolutionStageDisposition::SettledPostEffectFailure` or `ResolutionStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` forbids carrying single-use inputs after an irreversible effect settled or while unsettled in flight (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`ResolutionRecoveryAction::guidance_message`):
//! - `BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE`: Condition: `self` is any closed `ResolutionRecoveryAction` variant.
//!   Decision: exhaustive `match` projects each variant onto its concrete-independent, secret-free, actionable safe recovery guidance string that never suggests bypassing integrity verification, decryption authorization, `SET_MATCH`, or `SI-20` isolation (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the variant's non-empty static `&'static str` recovery guidance.
//!
//! Branches (`CiphertextSourceStage::into_source_stage` and `CiphertextSourceStage::try_from_source_stage`):
//! - `BRANCH-CIPHERTEXT-SOURCE-WIDEN`: Condition: `self` is any closed `CiphertextSourceStage` variant.
//!   Decision: exhaustive `match` widens each ciphertext source stage onto its matching `ResolutionSourceStage` variant from [`crate::declaration`] (`PR-07`).
//!   Dependency: none.
//!   Outcome: returns the matching `ResolutionSourceStage` (`requires_decryption_authorization() == true`).
//! - `BRANCH-CIPHERTEXT-SOURCE-NARROW-CIPHERTEXT`: Condition: `stage` is `LocalCiphertextHeldCredential`, `SwarmCiphertextHeldCredential`, or `SwarmCiphertextBoundedWaitGrant`.
//!   Decision: exhaustive `match` narrows the ciphertext source stage onto its matching `CiphertextSourceStage` (`PR-07`).
//!   Dependency: none.
//!   Outcome: returns `Ok(CiphertextSourceStage)`.
//! - `BRANCH-CIPHERTEXT-SOURCE-REFUSE-PLAINTEXT-OR-INGEST`: Condition: `stage` is `LocalPlaintextCas` or `IngestSource`.
//!   Decision: exhaustive `match` refuses non-ciphertext stages so plaintext CAS (`PR-06`) and upstream ingest (`PR-08`) remain unrepresentable inside ciphertext authorization refusals.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::NonCiphertextSourceStage { stage })`.
//!
//! Branches (`DefaultHedgedOnlyOperation::into_operation_kind` and `DefaultHedgedOnlyOperation::try_from_operation_kind`):
//! - `BRANCH-DEFAULT-HEDGED-OP-WIDEN`: Condition: `self` is any closed `DefaultHedgedOnlyOperation` variant.
//!   Decision: exhaustive `match` widens each default-hedged-only operation onto its matching `ResolutionStageOperationKind` variant from [`crate::declaration`] (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns the matching `ResolutionStageOperationKind` (`is_admitted_in_mode(ResolutionOperatingMode::CacheOnly) == false`).
//! - `BRANCH-DEFAULT-HEDGED-OP-NARROW-DISALLOWED`: Condition: `operation_kind` is `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, or `PrefetchSetMatch`.
//!   Decision: exhaustive `match` narrows the cache-only-disallowed operation onto its matching `DefaultHedgedOnlyOperation` (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Ok(DefaultHedgedOnlyOperation)`.
//! - `BRANCH-DEFAULT-HEDGED-OP-REFUSE-CACHE-ONLY-ADMITTED`: Condition: `operation_kind` is `ResolvePackage` or `EvaluateIndependenceHealth`.
//!   Decision: exhaustive `match` refuses cache-only-admitted operations so valid cache-only operations remain unrepresentable inside `CacheOnlyModeViolation` (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::OperationAdmittedInCacheOnly { operation_kind })`.
//!
//! Branches (`GrantRequestRefusalReason::into_asset_disposition` and `GrantRequestRefusalReason::try_from_asset_disposition`):
//! - `BRANCH-GRANT-REFUSAL-WIDEN`: Condition: `self` is any closed `GrantRequestRefusalReason` variant.
//!   Decision: exhaustive `match` widens each refusal reason onto its matching non-emitting `GrantRequestAssetDisposition` variant from [`crate::declaration`] (`PR-10`).
//!   Dependency: none.
//!   Outcome: returns the matching `GrantRequestAssetDisposition` (`emits_chain_grant_request() == false`).
//! - `BRANCH-GRANT-REFUSAL-NARROW-NON-EMITTING`: Condition: `disposition` is any non-emitting `GrantRequestAssetDisposition` variant (`QueuedBehindKeyRegistration`, `QueuedInfrastructureUnavailable`, `SkippedAlreadyHeld`, `SkippedAbsentFromLedger`, `WithdrawnDeadDeploymentRoot`, `RoutedExplicitPublisherPolicy`, or `PricedNoticeOnlyNoTransaction`).
//!   Decision: exhaustive `match` narrows the non-emitting asset disposition onto its matching `GrantRequestRefusalReason` (`PR-10`).
//!   Dependency: none.
//!   Outcome: returns `Ok(GrantRequestRefusalReason)`.
//! - `BRANCH-GRANT-REFUSAL-REFUSE-ELIGIBLE-FREE`: Condition: `disposition` equals `GrantRequestAssetDisposition::EligibleBatchedFree`.
//!   Decision: exhaustive `match` refuses an eligible free asset so emitted grant requests remain unrepresentable inside `GrantRequestAssetRefused` (`PR-10`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::EligibleGrantAssetNotRefused)`.
//!
//! Branches (`UnreadyHealthProbeStatus::into_probe_status` and `UnreadyHealthProbeStatus::try_from_probe_status`):
//! - `BRANCH-UNREADY-PROBE-WIDEN`: Condition: `self` is any closed `UnreadyHealthProbeStatus` variant.
//!   Decision: exhaustive `match` widens each unready status onto its matching non-ready `ActiveHealthProbeStatus` variant from [`crate::declaration`] (`PR-12`, `SI-20`).
//!   Dependency: none.
//!   Outcome: returns the matching `ActiveHealthProbeStatus` (`is_ready() == false`).
//! - `BRANCH-UNREADY-PROBE-NARROW-UNREADY`: Condition: `status` is `NotReadyEndpointNonfunctional`, `NotReadyProbeDeadlineExceeded`, or `SkippedCacheOnlyBypass`.
//!   Decision: exhaustive `match` narrows the unready probe status onto its matching `UnreadyHealthProbeStatus` (`PR-12`, `SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Ok(UnreadyHealthProbeStatus)`.
//! - `BRANCH-UNREADY-PROBE-REFUSE-READY`: Condition: `status` equals `ActiveHealthProbeStatus::ReadyActiveProbePassed`.
//!   Decision: exhaustive `match` refuses a passing active readiness probe so a ready component remains unrepresentable inside `HealthProbeComponentUnready` (`PR-12`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::ReadyProbeStatusNotAFailure)`.
//!
//! Branches (`SourceExhaustionReport::try_new`):
//! - `BRANCH-EXHAUSTION-HEDGE-DELAY-OUT-OF-BOUNDS`: Condition: `params.hedge_delay_millis < MIN_HEDGE_DELAY_MILLIS` or `params.hedge_delay_millis > MAX_HEDGE_DELAY_MILLIS`.
//!   Decision: rejects zero or unbounded per-source hedge delay outside the declared [`crate::declaration`] bounds (`PR-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::HedgeDelayOutOfBounds { actual_millis, min_millis: MIN_HEDGE_DELAY_MILLIS, max_millis: MAX_HEDGE_DELAY_MILLIS })`.
//! - `BRANCH-EXHAUSTION-GRANT-WAIT-OUT-OF-BOUNDS`: Condition: `params.hedge_delay_millis` lies within bounds, `params.operating_mode == ResolutionOperatingMode::DefaultHedged`, and `params.bounded_grant_wait_millis` is `Some(wait)` where `wait < MIN_GRANT_WAIT_BUDGET_MILLIS` or `wait > MAX_GRANT_WAIT_BUDGET_MILLIS`.
//!   Decision: rejects zero or unbounded ingest-unavailable grant-wait budgets outside the declared [`crate::declaration`] bounds (`PR-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::GrantWaitBudgetOutOfBounds { actual_millis: wait, min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS, max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS })`.
//! - `BRANCH-EXHAUSTION-INVALID-MODE-STATE`: Condition: `params.hedge_delay_millis` lies within bounds, and either `params.operating_mode == ResolutionOperatingMode::CacheOnly` violates `(last_attempted_stage == IngestSource && bounded_grant_wait_millis.is_none() && !request_left_pending && !acquisition_running)` (`SI-20`), or `params.operating_mode == ResolutionOperatingMode::DefaultHedged` has no out-of-bounds `Some(wait)` and violates `(last_attempted_stage == SwarmCiphertextBoundedWaitGrant && bounded_grant_wait_millis.is_some() && request_left_pending && acquisition_running)` (`PR-03`).
//!   Decision: enforces exact `PR-03` pending-request/running-acquisition exhaustion invariants in default hedged mode and zero-request/zero-acquisition isolation in cache-only mode (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::InvalidSourceExhaustionState { operating_mode: params.operating_mode })`.
//! - `BRANCH-EXHAUSTION-REPORT-VALID`: Condition: hedge delay, mode-appropriate grant-wait budget, last attempted stage, and pending/acquisition flags all satisfy `PR-03` and `SI-20`.
//!   Decision: admits the validated `SourceExhaustionReport`.
//!   Dependency: none.
//!   Outcome: returns `Ok(SourceExhaustionReport)`.
//!
//! Branches (`CompetingRootsReport::try_new`):
//! - `BRANCH-COMPETING-ROOTS-COUNT-OUT-OF-BOUNDS`: Condition: `params.competing_roots.len() < MIN_COMPETING_ROOTS_REPORTED` (`2`) or `params.competing_roots.len() > usize::from(MAX_COMPETING_ROOTS_REPORTED)` (`32`).
//!   Decision: rejects empty, single-root, or oversized competing-root lists so fail-closed `PR-09` ambiguity always names at least two roots within the declared [`crate::declaration`] ceiling.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::CompetingRootsCountOutOfBounds { actual_count, min_count: MIN_COMPETING_ROOTS_REPORTED, max_count: usize::from(MAX_COMPETING_ROOTS_REPORTED) })`.
//! - `BRANCH-COMPETING-ROOTS-DUPLICATE-REFUSED`: Condition: `params.competing_roots.len()` lies within `[2, 32]` and inserting each root into a `BTreeSet<CtMerkle512Root>` detects a duplicate root.
//!   Decision: rejects duplicate entries so every reported competing root is distinct (`PR-09`).
//!   Dependency: `BTreeSet::insert`.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::DuplicateCompetingRoot)`.
//! - `BRANCH-COMPETING-ROOTS-VALID`: Condition: `params.competing_roots` holds between `2` and `32` pairwise distinct `CtMerkle512Root` values.
//!   Decision: admits the validated ordered `CompetingRootsReport` (`PR-09`).
//!   Dependency: `BTreeSet::insert`.
//!   Outcome: returns `Ok(CompetingRootsReport)`.
//!
//! Branches (`SetMatchMismatchReport::try_new`):
//! - `BRANCH-SET-MATCH-IDENTICAL-DIGESTS-REFUSED`: Condition: `params.held_parameter_set == params.granted_parameter_set`.
//!   Decision: refuses reporting a `SET_MATCH` mismatch when the held deployment already matches the granted parameter set (`PR-11`).
//!   Dependency: `PartialEq::eq`.
//!   Outcome: returns `Err(ResolutionStageErrorValidationError::IdenticalParameterSetsNotAMismatch)`.
//! - `BRANCH-SET-MATCH-MISMATCH-VALID`: Condition: `params.held_parameter_set != params.granted_parameter_set`.
//!   Decision: admits the validated `SetMatchMismatchReport` identifying the mismatched held deployment and granted parameter set requiring refetch (`PR-11`).
//!   Dependency: `PartialEq::eq`.
//!   Outcome: returns `Ok(SetMatchMismatchReport)`.
//!
//! Branches (`ResolutionStageRefusalDetail::kind` and `ResolutionStageRefusalDetail::admits_disposition`):
//! - `BRANCH-REFUSAL-DETAIL-KIND`: Condition: `self` is any closed `ResolutionStageRefusalDetail` variant.
//!   Decision: exhaustive `match` projects each variant onto its matching `ResolutionStageRefusalDetailKind` identifier.
//!   Dependency: none.
//!   Outcome: returns the matching `ResolutionStageRefusalDetailKind`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY`: Condition: `self` is `ReceiptFormRefusal`, `UnselectedIdentifier`, `KeyPayloadMismatch`, `CrossSlotRelationViolation`, `AllSourcesExhausted`, `SourceOrderViolation`, `PlaintextCasIsolationViolation`, `PlaintextIntegrityMismatch`, `CiphertextAuthorizationRequired`, `UpstreamServeBlockedByBackgroundWork`, `CompetingAliasRootsUnresolved`, `GrantRequestAssetRefused`, `DeadDeploymentRootDetected`, `PrefetchDeferredByConstraint`, `SetMatchDeploymentMismatch`, `IndependenceEvaluationIncomplete`, `HealthProbeComponentUnready`, or `CacheOnlyModeViolation`.
//!   Decision: exhaustive `match` admits `ValueRefusal` and `PreEffectFailure` and refuses `SettledPostEffectFailure` and `AmbiguousInFlightFailure` because these family refusals occur before an irreversible write settles or enters unsettled in-flight custody (`PR-03`, `PR-06` to `PR-12`, `SI-20`, `XA-04`).
//!   Dependency: `ResolutionStageDisposition::permits_single_use_recovery`.
//!   Outcome: returns `true` for `ValueRefusal` and `PreEffectFailure`, and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-SETTLED-OR-VALUE-REFUSAL`: Condition: `self` is `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` admits `ValueRefusal` and `SettledPostEffectFailure` and refuses `PreEffectFailure` and `AmbiguousInFlightFailure`.
//!   Dependency: none.
//!   Outcome: returns `true` for `ValueRefusal` and `SettledPostEffectFailure`, and `false` for `PreEffectFailure` and `AmbiguousInFlightFailure`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-LIVE-LEASE-CONFLICT`: Condition: `self` is `LiveLeaseConflict`.
//!   Decision: exhaustive `match` admits `ValueRefusal`, `PreEffectFailure`, and `AmbiguousInFlightFailure` and refuses `SettledPostEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `true` for `ValueRefusal`, `PreEffectFailure`, and `AmbiguousInFlightFailure`, and `false` for `SettledPostEffectFailure`.
//!
//! Branches (`ResolutionStageError::try_from_refusal`):
//! - `BRANCH-ERROR-FROM-REFUSAL-INCOMPATIBLE-DISPOSITION`: Condition: `!params.detail.admits_disposition(params.disposition)`.
//!   Decision: refuses incompatible `(disposition, detail)` pairing before constructing `ResolutionStageError` and preserves `params.unconsumed_single_use_inputs` by move (`XA-04`).
//!   Dependency: `ResolutionStageRefusalDetail::admits_disposition` and `ResolutionStageRefusalDetail::kind`.
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` holding `IncompatibleDispositionForRefusalDetail { disposition: params.disposition, detail_kind: params.detail.kind() }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: None`.
//! - `BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-FORBIDDEN`: Condition: `params.detail.admits_disposition(params.disposition)` holds, `!params.unconsumed_single_use_inputs.is_empty()`, and either `matches!(params.detail, ResolutionStageRefusalDetail::ReplayedFailure { .. } | ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput)` or `!params.disposition.permits_single_use_recovery()`.
//!   Decision: enforces that `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` never carry single-use resolution inputs, returning the moved inputs unchanged inside the construction error (`XA-04`).
//!   Dependency: `ResolutionStageDisposition::permits_single_use_recovery`, `ResolutionStageRefusalDetail::kind`, and `ResolutionStageUnconsumedSingleUseInputs::is_empty`.
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` holding `SingleUseInputsForbiddenForDispositionOrDetail { disposition: params.disposition, detail_kind: Some(params.detail.kind()) }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: None`.
//! - `BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-COUNT-EXCEEDS-MAX`: Condition: disposition and single-use recovery checks pass and either `params.unconsumed_single_use_inputs.signed_intent_count() > max_count` or `params.unconsumed_single_use_inputs.extra_single_use_count() > max_count`, where `max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)` (`256`).
//!   Decision: refuses oversized single-use input batches exceeding `MAX_GRANT_REQUEST_BATCH_SIZE` from [`crate::declaration`] while returning `params.unconsumed_single_use_inputs` by move (`PR-10`, `XA-04`).
//!   Dependency: `ResolutionStageUnconsumedSingleUseInputs::signed_intent_count` and `ResolutionStageUnconsumedSingleUseInputs::extra_single_use_count`.
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` holding `SingleUseInputCountExceedsMaximum { actual_signed_intent_count, actual_extra_single_use_count, max_count }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: None`.
//! - `BRANCH-ERROR-FROM-REFUSAL-VALID`: Condition: `params.detail.admits_disposition(params.disposition)` holds, single-use inputs are empty whenever forbidden, and both single-use bucket counts lie within `0..=max_count`.
//!   Decision: constructs uniquely owned, thread-safe, move-only `ResolutionStageError` carrying `params.detail`, `params.operating_mode`, `params.operation_kind`, `params.failed_capability`, `params.recovery_action`, and moved `params.unconsumed_single_use_inputs` (`PR-03`, `PR-06` to `PR-12`, `SI-20`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ResolutionStageError)`.
//!
//! Branches (`ResolutionStageError::try_from_member_source`):
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-FORBIDDEN`: Condition: `!params.unconsumed_single_use_inputs.is_empty()` and `!params.disposition.permits_single_use_recovery()`.
//!   Decision: refuses carrying single-use inputs on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, returning both `params.unconsumed_single_use_inputs` and `Some(params.source)` by move (`XA-04`).
//!   Dependency: `ResolutionStageDisposition::permits_single_use_recovery` and `ResolutionStageUnconsumedSingleUseInputs::is_empty`.
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` holding `SingleUseInputsForbiddenForDispositionOrDetail { disposition: params.disposition, detail_kind: None }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: Some(params.source)`.
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-COUNT-EXCEEDS-MAX`: Condition: single-use recovery gating passes and either `signed_intent_count() > max_count` or `extra_single_use_count() > max_count`, where `max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)` (`256`).
//!   Decision: refuses oversized single-use input batches while returning both `params.unconsumed_single_use_inputs` and `Some(params.source)` by move (`PR-10`, `XA-04`).
//!   Dependency: `ResolutionStageUnconsumedSingleUseInputs::signed_intent_count` and `ResolutionStageUnconsumedSingleUseInputs::extra_single_use_count`.
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` holding `SingleUseInputCountExceedsMaximum { actual_signed_intent_count, actual_extra_single_use_count, max_count }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: Some(params.source)`.
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE-VALID`: Condition: single-use inputs are empty whenever `!params.disposition.permits_single_use_recovery()` and both single-use bucket counts lie within `0..=max_count`.
//!   Decision: wraps `params.source` unchanged as a uniquely owned opaque `Box<dyn std::error::Error + Send + Sync + 'static>` alongside `params.disposition`, `params.operating_mode`, `params.operation_kind`, `params.failed_capability`, `params.recovery_action`, and moved `params.unconsumed_single_use_inputs` (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ResolutionStageError)`.
//!
//! Branches (`ResolutionStageError` cause inspection, `downcast_member_source`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-REFUSAL-CAUSE`: Condition: `ResolutionStageError` carries a family-level `ResolutionStageRefusalDetail`.
//!   Decision: exposes the refusal detail by reference and reports absence of any opaque member source across `refusal_detail`, `has_member_source`, `member_source`, `downcast_member_source::<E>`, and `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: `refusal_detail()` returns `Some(&ResolutionStageRefusalDetail)`, `has_member_source()` returns `false`, and `member_source()`, `downcast_member_source::<E>()`, and `Error::source()` each return `None`.
//! - `BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MATCH`: Condition: `ResolutionStageError` carries an opaque member source whose concrete type equals `E`.
//!   Decision: exposes the opaque source by reference and recovers `&E` via `std::error::Error::downcast_ref::<E>` without altering or cloning the source (`XA-04`).
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: `refusal_detail()` returns `None`, `has_member_source()` returns `true`, `member_source()` and `Error::source()` return `Some(source.as_ref())`, and `downcast_member_source::<E>()` returns `Some(&E)`.
//! - `BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MISMATCH`: Condition: `ResolutionStageError` carries an opaque member source whose concrete type differs from `E`.
//!   Decision: `downcast_ref::<E>` fails to match while preserving opaque source exposure through `member_source()` and `Error::source()`.
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: `downcast_member_source::<E>()` returns `None` while `has_member_source()` returns `true` and `member_source()` and `Error::source()` return `Some(source.as_ref())`.
//!
//! Branches (`ResolutionStageError` single-use inspection and move recovery: `has_unconsumed_single_use_inputs`, `unconsumed_signed_intent_count`, `unconsumed_extra_single_use_count`, `unconsumed_single_use_inputs`, and `into_unconsumed_single_use_inputs`):
//! - `BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY`: Condition: `ResolutionStageError` was constructed on `ValueRefusal` or `PreEffectFailure` with non-empty `ResolutionStageUnconsumedSingleUseInputs`.
//!   Decision: exposes counts and shared reference without copying or exposing secret bytes and moves the exact `ResolutionStageUnconsumedSingleUseInputs` out on `into_unconsumed_single_use_inputs(self)` (`PR-10`, `XA-04`).
//!   Dependency: `ResolutionStageUnconsumedSingleUseInputs::is_empty`, `ResolutionStageUnconsumedSingleUseInputs::signed_intent_count`, and `ResolutionStageUnconsumedSingleUseInputs::extra_single_use_count`.
//!   Outcome: `has_unconsumed_single_use_inputs()` returns `true`, bucket count getters return the exact counts, and `into_unconsumed_single_use_inputs(self)` returns the exact unconsumed inputs by move.
//! - `BRANCH-SINGLE-USE-RECOVERY-EMPTY`: Condition: `ResolutionStageError` carries empty `ResolutionStageUnconsumedSingleUseInputs` (including `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`).
//!   Decision: reports zero carried single-use inputs and yields an empty `ResolutionStageUnconsumedSingleUseInputs` on extraction.
//!   Dependency: `ResolutionStageUnconsumedSingleUseInputs::is_empty`, `ResolutionStageUnconsumedSingleUseInputs::signed_intent_count`, and `ResolutionStageUnconsumedSingleUseInputs::extra_single_use_count`.
//!   Outcome: `has_unconsumed_single_use_inputs()` returns `false`, both count getters return `0`, and `into_unconsumed_single_use_inputs(self)` returns an empty carrier.
//!
//! Branches (`ResolutionStageError` outer equality, secret-free `Debug`/`Display`, and `ResolutionStageErrorBuildError` recovery and outer equality):
//! - `BRANCH-ERROR-OUTER-EQUALITY-REFUSAL`: Condition: two `ResolutionStageError` values are compared via `PartialEq::eq` where at least one carries a `ResolutionStageRefusalDetail`.
//!   Decision: compares `disposition`, `operating_mode`, `operation_kind`, `failed_capability`, `recovery_action`, `ResolutionStageRefusalDetail` equality, and both carried single-use bucket counts (always `false` when one holds `Refusal` and the other holds `MemberSource`).
//!   Dependency: `PartialEq::eq`, `ResolutionStageUnconsumedSingleUseInputs::signed_intent_count`, and `ResolutionStageUnconsumedSingleUseInputs::extra_single_use_count`.
//!   Outcome: returns `true` iff every compared outer field, refusal detail, and single-use bucket count matches.
//! - `BRANCH-ERROR-OUTER-EQUALITY-MEMBER-SOURCE`: Condition: two `ResolutionStageError` values carrying opaque member sources are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `operating_mode`, `operation_kind`, `failed_capability`, `recovery_action`, and both carried single-use bucket counts while ignoring opaque member-source identity.
//!   Dependency: `PartialEq::eq`, `ResolutionStageUnconsumedSingleUseInputs::signed_intent_count`, and `ResolutionStageUnconsumedSingleUseInputs::extra_single_use_count`.
//!   Outcome: returns `true` iff every outer field and single-use bucket count matches.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `ResolutionStageError`, `ResolutionStageRefusalDetail`, `ResolutionStageRefusalErrorParams`, `ResolutionStageMemberErrorParams`, `ResolutionStageErrorValidationError`, or `ResolutionStageErrorBuildError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders concrete-independent `disposition.name()`, `operating_mode.name()`, `operation_kind.name()`, `failed_capability.name()`, `recovery_action.name()`, `recovery_action.guidance_message()`, cause metadata, and form-descriptor-only summaries for any carried single-use inputs via `ResolutionStageUnconsumedSingleUseInputs`, never reading or formatting raw secret bytes and never suggesting insecure bypasses (`XA-04`, `SI-20`).
//!   Dependency: identifier `name` helpers, `ResolutionRecoveryAction::guidance_message`, `ResolutionStageUnconsumedSingleUseInputs::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free concrete-independent diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-BUILD-ERROR-RECOVERY`: Condition: `ResolutionStageErrorBuildError` is inspected via `reason`, `unconsumed_single_use_inputs`, `unconsumed_signed_intent_count`, `unconsumed_extra_single_use_count`, `has_returned_source`, `downcast_returned_source::<E>`, or `std::error::Error::source`, or consumed via `into_unconsumed_single_use_inputs` or `into_parts`.
//!   Decision: exposes `reason` by reference and via `Error::source()`, downcasts any returned opaque source by reference without altering it, and returns moved `unconsumed_single_use_inputs` (and optional `returned_source`) intact (`XA-04`).
//!   Dependency: `ResolutionStageUnconsumedSingleUseInputs` count getters and `std::error::Error::downcast_ref`.
//!   Outcome: preserves validation reason, opaque source recovery, and unconsumed single-use inputs by move across every construction refusal.
//! - `BRANCH-BUILD-ERROR-OUTER-EQUALITY`: Condition: two `ResolutionStageErrorBuildError` values are compared via `PartialEq::eq`.
//!   Decision: compares `reason`, `has_returned_source()`, `unconsumed_signed_intent_count()`, and `unconsumed_extra_single_use_count()` while ignoring opaque `returned_source` identity.
//!   Dependency: `PartialEq::eq`, `ResolutionStageUnconsumedSingleUseInputs::signed_intent_count`, and `ResolutionStageUnconsumedSingleUseInputs::extra_single_use_count`.
//!   Outcome: returns `true` iff `reason`, `has_returned_source()`, and single-use bucket counts match.

mod error_fmt;
mod family_error;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod narrowed_subsets;
mod reports_and_refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_equality_and_fmt;
#[cfg(test)]
mod test_error_construction;
#[cfg(test)]
mod test_formatting;
#[cfg(test)]
mod test_inspection_and_recovery;
#[cfg(test)]
mod test_member_error_construction;
#[cfg(test)]
mod test_narrowed_subsets;
#[cfg(test)]
mod test_refusal_detail;
#[cfg(test)]
mod test_reports_and_refusal;

pub use self::interface::{
    CiphertextSourceStage, CiphertextSourceStageAdmissionReturn, CiphertextSourceStageReturn,
    CompetingRootsReport, CompetingRootsReportParams, CompetingRootsReportReturn,
    DefaultHedgedOnlyOperation, DefaultHedgedOnlyOperationAdmissionReturn,
    DefaultHedgedOnlyOperationReturn, GrantRequestRefusalReason,
    GrantRequestRefusalReasonAdmissionReturn, GrantRequestRefusalReasonReturn,
    MIN_COMPETING_ROOTS_REPORTED, ResolutionFailedCapability,
    ResolutionFailedCapabilityAdmissionReturn, ResolutionRecoveryAction,
    ResolutionRecoveryActionAdmissionReturn, ResolutionStageDisposition,
    ResolutionStageDispositionAdmissionReturn, ResolutionStageError,
    ResolutionStageErrorBuildError, ResolutionStageErrorBuildErrorParts,
    ResolutionStageErrorBuildReturn, ResolutionStageErrorDomain,
    ResolutionStageErrorDomainAdmissionReturn, ResolutionStageErrorValidationError,
    ResolutionStageMemberErrorParams, ResolutionStageRefusalDetail,
    ResolutionStageRefusalDetailKind, ResolutionStageRefusalDetailKindAdmissionReturn,
    ResolutionStageRefusalErrorParams, SetMatchMismatchReport, SetMatchMismatchReportParams,
    SetMatchMismatchReportReturn, SourceExhaustionReport, SourceExhaustionReportParams,
    SourceExhaustionReportReturn, UnreadyHealthProbeStatus,
    UnreadyHealthProbeStatusAdmissionReturn, UnreadyHealthProbeStatusReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CompetingRootsReportParamsOverrides, ResolutionStageErrorBuildErrorOverrides,
    ResolutionStageErrorBuildErrorPartsOverrides, ResolutionStageMemberErrorParamsOverrides,
    ResolutionStageRefusalErrorParamsOverrides, SetMatchMismatchReportParamsOverrides,
    SourceExhaustionReportParamsOverrides, build_competing_roots_report,
    build_competing_roots_report_params, build_resolution_stage_error_build_error,
    build_resolution_stage_error_build_error_parts, build_resolution_stage_member_error,
    build_resolution_stage_member_error_params, build_resolution_stage_refusal_error,
    build_resolution_stage_refusal_error_params, build_set_match_mismatch_report,
    build_set_match_mismatch_report_params, build_source_exhaustion_report,
    build_source_exhaustion_report_params,
};
