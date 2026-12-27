//! Uniquely owned thread-safe secret-free `HedgedResolutionError` confining inner errors across all `12` declared inner families (including `consumption-stage-port` and `chain-port/quorum_view`) plus `hashing-port` and `chain-forms-port`, and projecting into `ResolutionStageError` with by-move `ResolutionStageUnconsumedSingleUseInputs` recovery and `MAX_GRANT_REQUEST_BATCH_SIZE` fallback.
//!
//! Cross-references:
//! - Intra-package: [`crate::declaration`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`resolution_stage_port::declaration`], [`resolution_stage_port::error`], [`resolution_stage_port::acceptance`]
//! - Process, custody, and cryptographic inner ports: [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`]
//! - Ledger, storage, and swarm inner ports: [`chain_port::declaration`], [`chain_port::error`], [`chain_port::quorum_view`], [`storage_port::declaration`], [`storage_port::error`], [`transport_port::declaration`], [`transport_port::error`], [`discovery_port::declaration`], [`discovery_port::error`], [`seed_host_port::declaration`], [`seed_host_port::error`]
//! - CAS, ingest, custody, submission, and consumption-stage inner ports: [`cas_port::declaration`], [`cas_port::error`], [`ingest_port::declaration`], [`ingest_port::error`], [`custody_port::declaration`], [`custody_port::error`], [`submission_port::declaration`], [`submission_port::error`], [`consumption_stage_port::declaration`], [`consumption_stage_port::error`]
//!
//! This member-error folder sits inside `concrete-resolution-stage` (an in-process write-path irreversible application plan-stage concrete carrying zero sibling-concrete dependencies and zero peer-stage dependencies; it measures, stores, and reports zero durations).
//! It confines every inner family error unchanged inside a pointer-sized, uniquely owned, thread-safe, secret-free `HedgedResolutionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `std::mem::size_of::<HedgedResolutionError>() < 128` bytes), classifies concrete-independent `ResolutionStageDisposition`, `ResolutionFailedCapability`, `ResolutionRecoveryAction`, and optional `ResolutionInnerFamilySlot` metadata, and projects failures into `ResolutionStageError` with by-move `ResolutionStageUnconsumedSingleUseInputs` recovery and `MAX_GRANT_REQUEST_BATCH_SIZE` (`256`) split-off fallback so oversized pre-effect batches never drop unconsumed single-use wrappers (`PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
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
//! - `LC-12`
//! - `SI-13`
//! - `SI-20`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero production `Default` trait implementations, zero wildcard match arms over closed sets, and zero raw secret bytes in diagnostics):
//! - Upstream single-use recovery batch ceiling reused verbatim from [`resolution_stage_port::declaration`]:
//!   - `MAX_SINGLE_USE_RECOVERY_BATCH_SIZE: usize = MAX_GRANT_REQUEST_BATCH_SIZE as usize` (`256_usize`, aligning by-move recovery split-off with `ResolutionStageError::try_from_member_source` and `ResolutionStageError::try_from_refusal` bucket bounds in [`resolution_stage_port::error`]; `PR-10`, `LC-12`, `XA-04`).
//! - Protocol-level concrete refusal enum `HedgedResolutionProtocolRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, zero raw secret bytes):
//!   - `SourceExhausted(Box<SourceExhaustionReport>)` (`PR-03`, `SI-20`, over [`resolution_stage_port::error`]).
//!   - `CompetingAliasRoots(Box<CompetingRootsReport>)` (`PR-09`, over [`resolution_stage_port::error`]).
//!   - `SetMatchMismatch(Box<SetMatchMismatchReport>)` (`PR-11`, over [`resolution_stage_port::error`]).
//!   - `CiphertextAuthorizationRequired { asset_root: CtMerkle512Root, source_stage: CiphertextSourceStage }` (`PR-07`, over [`protocol_products::merkle_commitment`] and [`resolution_stage_port::error`]).
//!   - `PlaintextCasIsolationViolation { asset_root: CtMerkle512Root }` (`PR-06`).
//!   - `PlaintextIntegrityMismatch { asset_root: CtMerkle512Root, source_stage: ResolutionSourceStage }` (`PR-06`, `PR-08`, over [`resolution_stage_port::declaration`]).
//!   - `GrantRequestAssetRefused { asset_root: CtMerkle512Root, reason: GrantRequestRefusalReason }` (`PR-10`, `LC-12`, over [`resolution_stage_port::error`]).
//!   - `DeadDeploymentRootDetected { asset_root: CtMerkle512Root, deployment_id: DeploymentId }` (`PR-03`, `PR-10`, over [`protocol_products::deployment_identity`]).
//!   - `PrefetchDeferred { asset_root: CtMerkle512Root, constraint: PrefetchDeferralConstraint }` (`PR-11`, `SI-20`, over [`resolution_stage_port::declaration`]).
//!   - `IndependenceIncomplete { asset_root: CtMerkle512Root, pending_reason: IndependencePendingReason }` (`PR-12`, over [`resolution_stage_port::declaration`]).
//!   - `HealthProbeUnready { component: HealthProbeComponent, status: UnreadyHealthProbeStatus }` (`SI-13`, `SI-20`, over [`resolution_stage_port::declaration`] and [`resolution_stage_port::error`]).
//!   - `CacheOnlyModeViolation { forbidden_operation: DefaultHedgedOnlyOperation }` (`SI-20`, over [`resolution_stage_port::error`]).
//!   - `LeaseFencingConflict { idempotency_key: ExecutionStageIdempotencyKey, active_fencing_token: Option<FencingToken> }` (`PR-10`, `PR-11`, `XA-04`, over [`boundary_wrappers::idempotency_primitives`]).
//!   - Exposes `disposition(&self) -> ResolutionStageDisposition`, `failed_capability(&self) -> ResolutionFailedCapability`, `recovery_action(&self) -> ResolutionRecoveryAction`, and consuming `into_family_refusal_detail(self) -> ResolutionStageRefusalDetail`.
//! - Uniquely owned thread-safe member error `HedgedResolutionError` (move-only `!Clone`, `!Copy`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` because `CasError`, `CustodyError`, and `ChainFormsError` gate outer equality behind test configuration; every variant boxes its payload so `std::mem::size_of::<HedgedResolutionError>() < 128` bytes across all targets):
//!   - Inner family error variants across all `12` declared `ResolutionInnerFamilySlot` families plus `chain-port/quorum_view`, `hashing-port`, and `chain-forms-port` (each carrying the upstream family error unchanged and delegating `std::error::Error::source` to it):
//!     - `Cas(Box<CasError>)` ([`cas_port::error`]), `Ingest(Box<IngestError>)` ([`ingest_port::error`]), `ConsumptionStage(Box<ConsumptionStageError>)` ([`consumption_stage_port::error`]), `Chain(Box<ChainError>)` ([`chain_port::error`]), `QuorumView(Box<QuorumViewError>)` ([`chain_port::quorum_view`]), `Submission(Box<SubmissionError>)` ([`submission_port::error`]), `Transport(Box<TransportError>)` ([`transport_port::error`]), `Discovery(Box<DiscoveryError>)` ([`discovery_port::error`]), `SeedHost(Box<SeedHostError>)` ([`seed_host_port::error`]), `Custody(Box<CustodyError>)` ([`custody_port::error`]), `Storage(Box<StorageError>)` ([`storage_port::error`]), `Clock(Box<ClockError>)` ([`clock_port::error`]), `IdempotencyStore(Box<IdempotencyStoreError>)` ([`idempotency_store_port::error`]), `Hashing(Box<HashingError>)` ([`hashing_port::error`]), and `ChainForms(Box<ChainFormsError>)` ([`chain_forms_port::error`]).
//!   - Intra-package, pre-decode acceptance, owning-port declaration/validation, and resolution-protocol variants:
//!     - `Declaration(Box<HedgedResolutionDeclarationError>)` ([`crate::declaration`]), `Acceptance(Box<ResolutionStageCompositionRefusal>)` ([`resolution_stage_port::acceptance`]), `StageDeclaration(Box<ResolutionStageDeclarationError>)` ([`resolution_stage_port::declaration`]), `StageErrorValidation(Box<ResolutionStageErrorValidationError>)` ([`resolution_stage_port::error`]), and `ProtocolRefusal(Box<HedgedResolutionProtocolRefusal>)`.
//!   - Implements `From<E> for HedgedResolutionError` for all `20` carried error/refusal types above.
//!   - Exposes `disposition(&self) -> ResolutionStageDisposition`, `failed_capability(&self) -> ResolutionFailedCapability`, `recovery_action(&self) -> ResolutionRecoveryAction`, and `inner_family_slot(&self) -> Option<ResolutionInnerFamilySlot>`.
//!   - Rationale for uniform boxed variants: boxing every carried inner error and `HedgedResolutionProtocolRefusal` keeps `HedgedResolutionError` pointer-sized (`<= 16` bytes on 64-bit targets) so `Result<_, HedgedResolutionError>` across `hedged_resolver`, `grant_and_prefetch`, and `concrete` avoids stack inflation while preserving unique ownership and intact `std::error::Error::source` chaining.
//! - Move-only projection parameter structs, bounded-fallback carrier, named return aliases, and standalone projection functions (zero production `Default`, form-descriptor-only `Debug` and `Display` rendering zero raw secret bytes):
//!   - `ProjectResolutionStageErrorParams { pub error: HedgedResolutionError, pub operating_mode: ResolutionOperatingMode, pub operation_kind: ResolutionStageOperationKind, pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs }`.
//!   - `ProjectProtocolRefusalParams { pub refusal: HedgedResolutionProtocolRefusal, pub operating_mode: ResolutionOperatingMode, pub operation_kind: ResolutionStageOperationKind, pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs }`.
//!   - `BoundedResolutionStageErrorProjection { pub stage_error: ResolutionStageError, pub overflow_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs }` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - Named return and function-pointer aliases:
//!     - `BoundedProjectionReturn = Result<BoundedResolutionStageErrorProjection, ResolutionStageErrorBuildError>`.
//!     - `ProjectIntoResolutionStageErrorFn = fn(ProjectResolutionStageErrorParams) -> ResolutionStageErrorBuildReturn`.
//!     - `ProjectIntoResolutionStageErrorWithBatchFallbackFn = fn(ProjectResolutionStageErrorParams) -> BoundedProjectionReturn`.
//!     - `ProjectProtocolRefusalIntoStageErrorFn = fn(ProjectProtocolRefusalParams) -> ResolutionStageErrorBuildReturn`.
//!   - Standalone public projection functions:
//!     - `project_into_resolution_stage_error(params: ProjectResolutionStageErrorParams) -> ResolutionStageErrorBuildReturn`.
//!     - `project_into_resolution_stage_error_with_batch_fallback(params: ProjectResolutionStageErrorParams) -> BoundedProjectionReturn`.
//!     - `project_protocol_refusal_into_stage_error(params: ProjectProtocolRefusalParams) -> ResolutionStageErrorBuildReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `ProjectResolutionStageErrorParams` (`ProjectResolutionStageErrorParamsOverrides`, `build_project_resolution_stage_error_params`), `ProjectProtocolRefusalParams` (`ProjectProtocolRefusalParamsOverrides`, `build_project_protocol_refusal_params`), and `BoundedResolutionStageErrorProjection` (`BoundedResolutionStageErrorProjectionOverrides`, `build_bounded_resolution_stage_error_projection`), with zero enum builders on closed sets.
//!   - Standalone function mocks matching each `*Fn` alias: `mock_project_into_resolution_stage_error`, `mock_project_into_resolution_stage_error_with_batch_fallback`, and `mock_project_protocol_refusal_into_stage_error`.
//!
//! Branches (`HedgedResolutionProtocolRefusal::disposition`, `failed_capability`, `recovery_action`, and `into_family_refusal_detail`):
//! - `BRANCH-PROTOCOL-REFUSAL-DISPOSITION-PRE-EFFECT`: Condition: `self` is `SourceExhausted(_)`, `HealthProbeUnready { .. }`, or `LeaseFencingConflict { .. }`.
//!   Decision: exhaustive `match` classifies exhausted source resolution (`PR-03`, `SI-20`), unready active readiness probes (`SI-13`), and pre-custody lease fencing conflicts (`PR-10`, `PR-11`, `XA-04`) as `ResolutionStageDisposition::PreEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `ResolutionStageDisposition::PreEffectFailure`.
//! - `BRANCH-PROTOCOL-REFUSAL-DISPOSITION-VALUE-REFUSAL`: Condition: `self` is `CompetingAliasRoots(_)`, `SetMatchMismatch(_)`, `CiphertextAuthorizationRequired { .. }`, `PlaintextCasIsolationViolation { .. }`, `PlaintextIntegrityMismatch { .. }`, `GrantRequestAssetRefused { .. }`, `DeadDeploymentRootDetected { .. }`, `PrefetchDeferred { .. }`, `IndependenceIncomplete { .. }`, or `CacheOnlyModeViolation { .. }`.
//!   Decision: exhaustive `match` classifies deterministic protocol, integrity, authorization, grant-policy, prefetch-constraint, independence, and cache-only isolation refusals with zero irreversible effect performed as `ResolutionStageDisposition::ValueRefusal` (`PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-20`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `ResolutionStageDisposition::ValueRefusal`.
//! - `BRANCH-PROTOCOL-REFUSAL-CAPABILITY-AND-RECOVERY`: Condition: any closed `HedgedResolutionProtocolRefusal` variant is queried via `failed_capability(&self)` or `recovery_action(&self)`.
//!   Decision: exhaustive `match` maps each protocol refusal to its concrete-independent `ResolutionFailedCapability` and bypass-free `ResolutionRecoveryAction`:
//!   `SourceExhausted(report)` to `(HedgedSourceResolution, KeepRequestPendingAndAwaitAcquisition)` in `DefaultHedged` and `(HedgedSourceResolution, RestoreEndpointHealthOrSwitchMode)` in `CacheOnly`;
//!   `CompetingAliasRoots(_)` to `(OutagePackumentSynthesis, SupplyClientIntegrityEvidenceForAlias)`;
//!   `SetMatchMismatch(_)` to `(SetMatchPrefetch, RefetchMatchingParameterSetDeployment)`;
//!   `CiphertextAuthorizationRequired` to `(CiphertextAuthorization, CompleteAuthenticatedDecryptionWorkflow)`;
//!   `PlaintextCasIsolationViolation` to `(PlaintextCasLookup, VerifyPlaintextCasLocally)`;
//!   `PlaintextIntegrityMismatch { source_stage, .. }` to `(PlaintextCasLookup, VerifyPlaintextCasLocally)` on `LocalPlaintextCas`, `(UpstreamIngestServe, ServeVerifiedUpstreamWithoutBlocking)` on `IngestSource`, and `(HedgedSourceResolution, CompleteAuthenticatedDecryptionWorkflow)` on the three ciphertext stages;
//!   `GrantRequestAssetRefused { reason, .. }` to `GrantRequestBatching` paired with `ConfirmPricedEntitlementExplicitly` on `PricedNoticeOnlyNoTransaction`, `WaitForKeyRegistrationOrChainAvailability` on `QueuedBehindKeyRegistration | QueuedInfrastructureUnavailable`, and `InspectMemberDiagnosticsAndEscalate` on `SkippedAlreadyHeld | SkippedAbsentFromLedger | WithdrawnDeadDeploymentRoot | RoutedExplicitPublisherPolicy`;
//!   `DeadDeploymentRootDetected` to `(HedgedSourceResolution, ServeVerifiedUpstreamWithoutBlocking)`;
//!   `PrefetchDeferred { constraint, .. }` to `(CacheOnlyIsolation, RestoreEndpointHealthOrSwitchMode)` on `CacheOnlyBypass` and `(SetMatchPrefetch, RespectPrefetchLimitsAndRetryLater)` on all other constraints;
//!   `IndependenceIncomplete { pending_reason, .. }` to `IndependenceHealthProbe` paired with `ConfirmPricedEntitlementExplicitly` on `PricedNoticeOnly`, `RefetchMatchingParameterSetDeployment` on `SetMatchRefetchPending`, `WaitForKeyRegistrationOrChainAvailability` on `ChainUnavailable | RelayerUnavailable | KeyRegistrationPending`, and `RespectPrefetchLimitsAndRetryLater` on all remaining pending reasons;
//!   `HealthProbeUnready` to `(IndependenceHealthProbe, RestoreEndpointHealthOrSwitchMode)`;
//!   `CacheOnlyModeViolation` to `(CacheOnlyIsolation, RestoreEndpointHealthOrSwitchMode)`; and
//!   `LeaseFencingConflict` to `(FamilyDispatch, ReconcileLeaseFencedResolutionEffect)` (`PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
//!   Dependency: `SourceExhaustionReport::operating_mode` in [`resolution_stage_port::error`].
//!   Outcome: returns the deterministic `ResolutionFailedCapability` or `ResolutionRecoveryAction`.
//! - `BRANCH-PROTOCOL-REFUSAL-INTO-FAMILY-DETAIL`: Condition: `HedgedResolutionProtocolRefusal::into_family_refusal_detail(self)` is called on any closed variant.
//!   Decision: exhaustive `match` unboxes or moves carried reports and fields 1-to-1 into the corresponding `ResolutionStageRefusalDetail` variant (`AllSourcesExhausted`, `CompetingAliasRootsUnresolved`, `SetMatchDeploymentMismatch`, `CiphertextAuthorizationRequired`, `PlaintextCasIsolationViolation`, `PlaintextIntegrityMismatch`, `GrantRequestAssetRefused`, `DeadDeploymentRootDetected`, `PrefetchDeferredByConstraint`, `IndependenceEvaluationIncomplete`, `HealthProbeComponentUnready`, `CacheOnlyModeViolation`, or `LiveLeaseConflict`).
//!   Dependency: none.
//!   Outcome: returns `ResolutionStageRefusalDetail` whose `admits_disposition(self.disposition())` holds for every variant.
//!
//! Branches (`HedgedResolutionError::disposition`, `failed_capability`, `recovery_action`, and `inner_family_slot`):
//! - `BRANCH-MEMBER-ERROR-INNER-DISPOSITION-PROJECTION`: Condition: `self` is any of the `14` direct inner-port variants (`Cas`, `Ingest`, `ConsumptionStage`, `Chain`, `Submission`, `Transport`, `Discovery`, `SeedHost`, `Custody`, `Storage`, `Clock`, `IdempotencyStore`, `Hashing`, or `ChainForms`).
//!   Decision: exhaustive `match` maps the carried inner port's four-arm disposition (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) 1-to-1 onto `ResolutionStageDisposition` (`XA-04`).
//!   Dependency: each inner error's `disposition()` method across [`cas_port::error`], [`ingest_port::error`], [`consumption_stage_port::error`], [`chain_port::error`], [`submission_port::error`], [`transport_port::error`], [`discovery_port::error`], [`seed_host_port::error`], [`custody_port::error`], [`storage_port::error`], [`clock_port::error`], [`idempotency_store_port::error`], [`hashing_port::error`], and [`chain_forms_port::error`].
//!   Outcome: returns the exact matching `ResolutionStageDisposition`.
//! - `BRANCH-MEMBER-ERROR-QUORUM-VIEW-DISPOSITION`: Condition: `self` is `HedgedResolutionError::QuorumView(err)`.
//!   Decision: exhaustive `match` over `QuorumViewError` projects `QuorumViewError::Chain(chain_err)` through `chain_err.disposition()`, `QuorumViewError::Clock(clock_err)` through `clock_err.disposition()`, and all read-only quorum validation, ledger-view, invariant, freshness, and license-window refusal arms (`Validation`, `LedgerViews`, `ChainInvariant`, `ClockDeclaration`, `IdempotencyPrimitives`, `BackwardClockRegression`, `LicenseWindowClampedExpired`) to `ResolutionStageDisposition::ValueRefusal` (`PR-03`, `XA-04`).
//!   Dependency: `ChainError::disposition` in [`chain_port::error`] and `ClockError::disposition` in [`clock_port::error`].
//!   Outcome: returns the exact `ResolutionStageDisposition`.
//! - `BRANCH-MEMBER-ERROR-LOCAL-DISPOSITION`: Condition: `self` is `Declaration(_)`, `Acceptance(_)`, `StageDeclaration(_)`, `StageErrorValidation(_)`, or `ProtocolRefusal(refusal)`.
//!   Decision: exhaustive `match` maps `Declaration`, `Acceptance`, `StageDeclaration`, and `StageErrorValidation` to `ResolutionStageDisposition::ValueRefusal` and delegates `ProtocolRefusal(refusal)` to `refusal.disposition()`.
//!   Dependency: `HedgedResolutionProtocolRefusal::disposition`.
//!   Outcome: returns the exact `ResolutionStageDisposition`.
//! - `BRANCH-MEMBER-ERROR-CAPABILITY-RECOVERY-AND-SLOT`: Condition: any of the `20` closed `HedgedResolutionError` variants is queried via `failed_capability(&self)`, `recovery_action(&self)`, or `inner_family_slot(&self)`.
//!   Decision: exhaustive `match` attributes each of the `12` declared inner families (including `QuorumView` under `ResolutionInnerFamilySlot::Chain`) to `Some(slot)` and attributes `Hashing`, `ChainForms`, `Declaration`, `Acceptance`, `StageDeclaration`, `StageErrorValidation`, and `ProtocolRefusal` to `None`.
//!   Maps every variant to its concrete-independent `ResolutionFailedCapability` and disposition-aware bypass-free `ResolutionRecoveryAction` (routing `AmbiguousInFlightFailure` across inner ports to `ReconcileLeaseFencedResolutionEffect`, `SettledPostEffectFailure` on non-idempotency inner ports to `InspectMemberDiagnosticsAndEscalate`, `IdempotencyStore` non-`ValueRefusal` to `ReconcileLeaseFencedResolutionEffect`, `Declaration`/`Acceptance`/`StageDeclaration`/`StageErrorValidation` to `(ReceiptValidation, AlignPlanDeclarationAndRetry)`, and `ProtocolRefusal(refusal)` to `refusal.failed_capability()` / `refusal.recovery_action()`; `PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
//!   Dependency: `HedgedResolutionError::disposition`, `HedgedResolutionProtocolRefusal::failed_capability`, and `HedgedResolutionProtocolRefusal::recovery_action`.
//!   Outcome: returns the exact `ResolutionFailedCapability`, `ResolutionRecoveryAction`, or `Option<ResolutionInnerFamilySlot>`.
//!
//! Branches (`From<E> for HedgedResolutionError`):
//! - `BRANCH-MEMBER-ERROR-FROM-CONVERSION`: Condition: any of the `20` carried inner error, declaration/acceptance error, or `HedgedResolutionProtocolRefusal` types is converted via `From::from`.
//!   Decision: boxes the carried value unchanged into its dedicated `HedgedResolutionError` variant with zero lossy string conversion and zero secret inspection.
//!   Dependency: `Box::new`.
//!   Outcome: returns the owning `HedgedResolutionError` variant.
//!
//! Branches (`project_into_resolution_stage_error`):
//! - `BRANCH-PROJECT-MEMBER-ERROR-SUCCEEDS`: Condition: either `params.error.disposition().permits_single_use_recovery()` holds with `signed_intent_count() <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`) and `extra_single_use_count() <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`), or `!params.error.disposition().permits_single_use_recovery()` holds with `params.unconsumed_single_use_inputs.is_empty()`.
//!   Decision: classifies `(disposition, failed_capability, recovery_action)` from `params.error`, boxes `params.error` unchanged as `Box<dyn std::error::Error + Send + Sync + 'static>`, and delegates to `ResolutionStageError::try_from_member_source` carrying `params.unconsumed_single_use_inputs` by move (`PR-10`, `LC-12`, `XA-04`).
//!   Dependency: `HedgedResolutionError::disposition`, `failed_capability`, `recovery_action`, and `ResolutionStageError::try_from_member_source` in [`resolution_stage_port::error`].
//!   Outcome: returns `Ok(ResolutionStageError)` preserving typed `&HedgedResolutionError` downcasting and by-move single-use input recovery.
//! - `BRANCH-PROJECT-MEMBER-ERROR-BUILD-REFUSED`: Condition: either `!params.error.disposition().permits_single_use_recovery()` with `!params.unconsumed_single_use_inputs.is_empty()`, or `params.error.disposition().permits_single_use_recovery()` with `signed_intent_count() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` or `extra_single_use_count() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE`.
//!   Decision: delegates to `ResolutionStageError::try_from_member_source`, which refuses the invalid disposition/batch-size pairing while preserving both `params.unconsumed_single_use_inputs` and `Some(Box::new(params.error))` by move (`PR-10`, `XA-04`).
//!   Dependency: `ResolutionStageError::try_from_member_source` in [`resolution_stage_port::error`].
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` carrying `SingleUseInputsForbiddenForDispositionOrDetail` or `SingleUseInputCountExceedsMaximum`, moved `unconsumed_single_use_inputs`, and `returned_source: Some(Box<HedgedResolutionError>)`.
//!
//! Branches (`project_into_resolution_stage_error_with_batch_fallback`):
//! - `BRANCH-PROJECT-FALLBACK-POST-CUSTODY-FORBIDS-SINGLE-USE`: Condition: `!params.error.disposition().permits_single_use_recovery()` and `!params.unconsumed_single_use_inputs.is_empty()`.
//!   Decision: refuses attaching unconsumed single-use inputs to a `SettledPostEffectFailure` or `AmbiguousInFlightFailure` by delegating to `ResolutionStageError::try_from_member_source` without splitting or dropping inputs (`XA-04`).
//!   Dependency: `ResolutionStageDisposition::permits_single_use_recovery`, `ResolutionStageUnconsumedSingleUseInputs::is_empty`, and `ResolutionStageError::try_from_member_source` in [`resolution_stage_port::error`].
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` carrying `SingleUseInputsForbiddenForDispositionOrDetail`, moved `unconsumed_single_use_inputs`, and `returned_source: Some(Box<HedgedResolutionError>)`.
//! - `BRANCH-PROJECT-FALLBACK-WITHIN-BATCH-CEILING`: Condition: either `!params.error.disposition().permits_single_use_recovery()` with `params.unconsumed_single_use_inputs.is_empty()`, or `params.error.disposition().permits_single_use_recovery()` with `signed_intent_count() <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`) and `extra_single_use_count() <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`).
//!   Decision: constructs `stage_error` via `ResolutionStageError::try_from_member_source` carrying all `params.unconsumed_single_use_inputs` directly by move with an empty overflow carrier (`PR-10`, `LC-12`, `XA-04`).
//!   Dependency: `ResolutionStageError::try_from_member_source` in [`resolution_stage_port::error`] and `ResolutionStageUnconsumedSingleUseInputs::empty` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Ok(BoundedResolutionStageErrorProjection { stage_error, overflow_single_use_inputs })` with `overflow_single_use_inputs.is_empty() == true`.
//! - `BRANCH-PROJECT-FALLBACK-SPLITS-OVERFLOW-AT-MAX-BATCH`: Condition: `params.error.disposition().permits_single_use_recovery()` holds and either `params.unconsumed_single_use_inputs.signed_intent_count() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`) or `params.unconsumed_single_use_inputs.extra_single_use_count() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`).
//!   Decision: decomposes `params.unconsumed_single_use_inputs` via `into_parts()`, splits each vector exceeding `MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`) via `Vec::split_off(MAX_SINGLE_USE_RECOVERY_BATCH_SIZE)` preserving encounter order, constructs `stage_error` via `ResolutionStageError::try_from_member_source` carrying the first `<= 256` inputs per bucket, and returns the exact overflow tail by move in `overflow_single_use_inputs` so zero single-use inputs are dropped (`PR-10`, `LC-12`, `XA-04`).
//!   Dependency: `ResolutionStageUnconsumedSingleUseInputs::into_parts` and `from_parts` in [`resolution_stage_port::declaration`], and `ResolutionStageError::try_from_member_source` in [`resolution_stage_port::error`].
//!   Outcome: returns `Ok(BoundedResolutionStageErrorProjection { stage_error, overflow_single_use_inputs })` with `stage_error` holding `<= 256` per bucket and `overflow_single_use_inputs` holding every remaining input intact by move.
//!
//! Branches (`project_protocol_refusal_into_stage_error`):
//! - `BRANCH-PROJECT-PROTOCOL-REFUSAL-SUCCEEDS`: Condition: `params.unconsumed_single_use_inputs.signed_intent_count() <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`) and `params.unconsumed_single_use_inputs.extra_single_use_count() <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`) (every `HedgedResolutionProtocolRefusal` variant has a `ValueRefusal` or `PreEffectFailure` disposition admitted by its mapped `ResolutionStageRefusalDetail`).
//!   Decision: extracts `(disposition, failed_capability, recovery_action)` and converts `params.refusal` via `into_family_refusal_detail()` before delegating to `ResolutionStageError::try_from_refusal` carrying `params.unconsumed_single_use_inputs` by move (`PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
//!   Dependency: `HedgedResolutionProtocolRefusal::disposition`, `failed_capability`, `recovery_action`, `into_family_refusal_detail`, and `ResolutionStageError::try_from_refusal` in [`resolution_stage_port::error`].
//!   Outcome: returns `Ok(ResolutionStageError)` carrying the family-level `ResolutionStageRefusalDetail` and moved `unconsumed_single_use_inputs`.
//! - `BRANCH-PROJECT-PROTOCOL-REFUSAL-BATCH-EXCEEDED`: Condition: `params.unconsumed_single_use_inputs.signed_intent_count() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`) or `params.unconsumed_single_use_inputs.extra_single_use_count() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE` (`256`).
//!   Decision: delegates to `ResolutionStageError::try_from_refusal`, which refuses the oversized single-use batch while returning `params.unconsumed_single_use_inputs` intact by move (`PR-10`, `XA-04`).
//!   Dependency: `ResolutionStageError::try_from_refusal` in [`resolution_stage_port::error`].
//!   Outcome: returns `Err(ResolutionStageErrorBuildError)` carrying `SingleUseInputCountExceedsMaximum`, moved `unconsumed_single_use_inputs`, and `returned_source: None`.
//!
//! Branches (`HedgedResolutionError::fmt`, `HedgedResolutionProtocolRefusal::fmt`, `HedgedResolutionError::source`, and `#[cfg(any(test, feature = "test-support"))]` outer `PartialEq`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `HedgedResolutionError` or `HedgedResolutionProtocolRefusal` variant is formatted via `std::fmt::Display` (or `ProjectResolutionStageErrorParams`, `ProjectProtocolRefusalParams`, or `BoundedResolutionStageErrorProjection` via `std::fmt::Debug` / `Display`).
//!   Decision: exhaustive `match` renders concrete-independent `disposition.name()`, `failed_capability.name()`, `recovery_action.name()`, optional `inner_family_slot.name()`, non-secret root/deployment/slot/reason metadata, form-descriptor-only single-use summaries, or delegated inner-error `Display`, never reading or formatting raw secret bytes (`XA-04`).
//!   Dependency: identifier `name()` helpers in [`resolution_stage_port::declaration`] and [`resolution_stage_port::error`], `ResolutionStageUnconsumedSingleUseInputs::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-INNER-DELEGATE`: Condition: `self` is any of the `19` carried-error variants (`Cas`, `Ingest`, `ConsumptionStage`, `Chain`, `QuorumView`, `Submission`, `Transport`, `Discovery`, `SeedHost`, `Custody`, `Storage`, `Clock`, `IdempotencyStore`, `Hashing`, `ChainForms`, `Declaration`, `Acceptance`, `StageDeclaration`, or `StageErrorValidation`).
//!   Decision: exhaustive `match` exposes the carried inner error reference via `std::error::Error::source` so callers and `plan-orchestrator` recover every inner family or member error by reference via standard error-trait downcasting (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `Some(inner.as_ref())`.
//! - `BRANCH-ERROR-SOURCE-PROTOCOL-REFUSAL-NONE`: Condition: `self` is `HedgedResolutionError::ProtocolRefusal(_)`.
//!   Decision: exhaustive `match` identifies the refusal as originating directly inside `concrete-resolution-stage` with zero lower error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-TEST-OUTER-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `HedgedResolutionError` or `BoundedResolutionStageErrorProjection` values are compared via `PartialEq::eq`.
//!   Decision: exhaustive `match` delegates matching variants to their inner error's `PartialEq` (or `HedgedResolutionProtocolRefusal::eq`) and returns `false` across mismatched variants, while `BoundedResolutionStageErrorProjection` compares `stage_error` and `overflow_single_use_inputs` via `PartialEq`.
//!   Dependency: inner error `PartialEq::eq` implementations.
//!   Outcome: returns `true` iff variants and compared outer/test-support fields match.

mod interface;
mod member_error;
#[cfg(any(test, feature = "test-support"))]
mod member_error_eq;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod projection;
mod protocol_refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_member_error;
#[cfg(test)]
mod test_projection;

pub use self::interface::{
    BoundedProjectionReturn, BoundedResolutionStageErrorProjection, HedgedResolutionError,
    HedgedResolutionProtocolRefusal, MAX_SINGLE_USE_RECOVERY_BATCH_SIZE,
    ProjectIntoResolutionStageErrorFn, ProjectIntoResolutionStageErrorWithBatchFallbackFn,
    ProjectProtocolRefusalIntoStageErrorFn, ProjectProtocolRefusalParams,
    ProjectResolutionStageErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BoundedResolutionStageErrorProjectionOverrides, ProjectProtocolRefusalParamsOverrides,
    ProjectResolutionStageErrorParamsOverrides, build_bounded_resolution_stage_error_projection,
    build_project_protocol_refusal_params, build_project_resolution_stage_error_params,
    mock_project_into_resolution_stage_error,
    mock_project_into_resolution_stage_error_with_batch_fallback,
    mock_project_protocol_refusal_into_stage_error,
};
pub use self::projection::{
    project_into_resolution_stage_error, project_into_resolution_stage_error_with_batch_fallback,
    project_protocol_refusal_into_stage_error,
};
