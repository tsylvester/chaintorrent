//! Flat topological DAG stage execution across admitted stages with run-level saga progress persistence, reverse-topological compensation, finalizer execution, unconsumed single-use wrapper move recovery, and drain-to-deadline lease abandonment without renewal.
//!
//! Dependencies:
//! - [`crate::error`]
//! - [`crate::plan_intake`]
//! - [`crate::fold`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::piece_geometry`]
//! - [`protocol_products::merkle_commitment`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::swarm_locators`]
//! - [`protocol_products::credential_forms`]
//! - [`protocol_products::capsule_and_key_forms`]
//! - [`protocol_products::envelope_and_pop_forms`]
//! - [`protocol_products::delivery_statements`]
//! - [`protocol_products::intent_and_voucher_forms`]
//! - [`protocol_products::compatibility_suite`]
//! - [`artifact_verifier_port::declaration`]
//! - [`artifact_verifier_port::error`]
//! - [`artifact_verifier_port::port`]
//! - [`artifact_verifier_port::acceptance`]
//! - [`artifact_verifier_port::call`]
//! - [`at_rest_cipher_port::declaration`]
//! - [`at_rest_cipher_port::error`]
//! - [`at_rest_cipher_port::port`]
//! - [`at_rest_cipher_port::acceptance`]
//! - [`at_rest_cipher_port::call`]
//! - [`cas_port::declaration`]
//! - [`cas_port::error`]
//! - [`cas_port::port`]
//! - [`cas_port::acceptance`]
//! - [`cas_port::call`]
//! - [`chain_forms_port::declaration`]
//! - [`chain_forms_port::error`]
//! - [`chain_forms_port::port`]
//! - [`chain_forms_port::acceptance`]
//! - [`chain_forms_port::call`]
//! - [`chain_port::ledger_views`]
//! - [`chain_port::declaration`]
//! - [`chain_port::error`]
//! - [`chain_port::port`]
//! - [`chain_port::acceptance`]
//! - [`chain_port::call`]
//! - [`chain_port::quorum_view`]
//! - [`cipher_port::declaration`]
//! - [`cipher_port::error`]
//! - [`cipher_port::port`]
//! - [`cipher_port::acceptance`]
//! - [`cipher_port::call`]
//! - [`claim_stage_port::declaration`]
//! - [`claim_stage_port::error`]
//! - [`claim_stage_port::port`]
//! - [`claim_stage_port::acceptance`]
//! - [`claim_stage_port::call`]
//! - [`claim_verifier_port::declaration`]
//! - [`claim_verifier_port::error`]
//! - [`claim_verifier_port::port`]
//! - [`claim_verifier_port::acceptance`]
//! - [`claim_verifier_port::call`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//! - [`clock_port::port`]
//! - [`clock_port::acceptance`]
//! - [`clock_port::call`]
//! - [`consumption_stage_port::declaration`]
//! - [`consumption_stage_port::error`]
//! - [`consumption_stage_port::port`]
//! - [`consumption_stage_port::acceptance`]
//! - [`consumption_stage_port::call`]
//! - [`credential_store_port::declaration`]
//! - [`credential_store_port::error`]
//! - [`credential_store_port::port`]
//! - [`credential_store_port::acceptance`]
//! - [`credential_store_port::call`]
//! - [`custody_port::declaration`]
//! - [`custody_port::error`]
//! - [`custody_port::port`]
//! - [`custody_port::acceptance`]
//! - [`custody_port::call`]
//! - [`delivery_stage_port::declaration`]
//! - [`delivery_stage_port::error`]
//! - [`delivery_stage_port::port`]
//! - [`delivery_stage_port::acceptance`]
//! - [`delivery_stage_port::call`]
//! - [`discovery_port::declaration`]
//! - [`discovery_port::error`]
//! - [`discovery_port::port`]
//! - [`discovery_port::acceptance`]
//! - [`discovery_port::call`]
//! - [`discovery_port::admit_peers`]
//! - [`discovery_port::aggregate`]
//! - [`entropy_port::declaration`]
//! - [`entropy_port::error`]
//! - [`entropy_port::port`]
//! - [`entropy_port::acceptance`]
//! - [`entropy_port::call`]
//! - [`envelope_port::declaration`]
//! - [`envelope_port::error`]
//! - [`envelope_port::port`]
//! - [`envelope_port::acceptance`]
//! - [`envelope_port::call`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//! - [`filesystem_port::acceptance`]
//! - [`filesystem_port::call`]
//! - [`firewall_port::declaration`]
//! - [`firewall_port::error`]
//! - [`firewall_port::port`]
//! - [`firewall_port::acceptance`]
//! - [`firewall_port::call`]
//! - [`first_finder_stage_port::declaration`]
//! - [`first_finder_stage_port::error`]
//! - [`first_finder_stage_port::port`]
//! - [`first_finder_stage_port::acceptance`]
//! - [`first_finder_stage_port::call`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`hashing_port::port`]
//! - [`hashing_port::acceptance`]
//! - [`hashing_port::call`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`idempotency_store_port::port`]
//! - [`idempotency_store_port::acceptance`]
//! - [`idempotency_store_port::call`]
//! - [`identity_port::declaration`]
//! - [`identity_port::error`]
//! - [`identity_port::port`]
//! - [`identity_port::acceptance`]
//! - [`identity_port::call`]
//! - [`identity_stage_port::declaration`]
//! - [`identity_stage_port::error`]
//! - [`identity_stage_port::port`]
//! - [`identity_stage_port::acceptance`]
//! - [`identity_stage_port::call`]
//! - [`ingest_port::declaration`]
//! - [`ingest_port::error`]
//! - [`ingest_port::port`]
//! - [`ingest_port::acceptance`]
//! - [`ingest_port::call`]
//! - [`install_stage_port::declaration`]
//! - [`install_stage_port::error`]
//! - [`install_stage_port::port`]
//! - [`install_stage_port::acceptance`]
//! - [`install_stage_port::call`]
//! - [`ipc_port::declaration`]
//! - [`ipc_port::error`]
//! - [`ipc_port::port`]
//! - [`ipc_port::acceptance`]
//! - [`ipc_port::call`]
//! - [`kdf_port::declaration`]
//! - [`kdf_port::error`]
//! - [`kdf_port::port`]
//! - [`kdf_port::acceptance`]
//! - [`kdf_port::call`]
//! - [`kem_port::declaration`]
//! - [`kem_port::error`]
//! - [`kem_port::port`]
//! - [`kem_port::acceptance`]
//! - [`kem_port::call`]
//! - [`lifecycle_port::declaration`]
//! - [`lifecycle_port::error`]
//! - [`lifecycle_port::port`]
//! - [`lifecycle_port::acceptance`]
//! - [`lifecycle_port::call`]
//! - [`operator_escalation_port::declaration`]
//! - [`operator_escalation_port::error`]
//! - [`operator_escalation_port::port`]
//! - [`operator_escalation_port::acceptance`]
//! - [`operator_escalation_port::call`]
//! - [`package_host_port::declaration`]
//! - [`package_host_port::error`]
//! - [`package_host_port::port`]
//! - [`package_host_port::acceptance`]
//! - [`package_host_port::call`]
//! - [`pairing_stage_port::declaration`]
//! - [`pairing_stage_port::error`]
//! - [`pairing_stage_port::port`]
//! - [`pairing_stage_port::acceptance`]
//! - [`pairing_stage_port::call`]
//! - [`payment_port::declaration`]
//! - [`payment_port::error`]
//! - [`payment_port::port`]
//! - [`payment_port::acceptance`]
//! - [`payment_port::call`]
//! - [`platform_paths_port::declaration`]
//! - [`platform_paths_port::error`]
//! - [`platform_paths_port::port`]
//! - [`platform_paths_port::acceptance`]
//! - [`platform_paths_port::call`]
//! - [`proof_port::declaration`]
//! - [`proof_port::error`]
//! - [`proof_port::port`]
//! - [`proof_port::acceptance`]
//! - [`proof_port::call`]
//! - [`publish_stage_port::declaration`]
//! - [`publish_stage_port::error`]
//! - [`publish_stage_port::port`]
//! - [`publish_stage_port::acceptance`]
//! - [`publish_stage_port::call`]
//! - [`publisher_proof_port::declaration`]
//! - [`publisher_proof_port::error`]
//! - [`publisher_proof_port::port`]
//! - [`publisher_proof_port::acceptance`]
//! - [`publisher_proof_port::call`]
//! - [`redirect_port::declaration`]
//! - [`redirect_port::error`]
//! - [`redirect_port::port`]
//! - [`redirect_port::acceptance`]
//! - [`redirect_port::call`]
//! - [`resolution_stage_port::declaration`]
//! - [`resolution_stage_port::error`]
//! - [`resolution_stage_port::port`]
//! - [`resolution_stage_port::acceptance`]
//! - [`resolution_stage_port::call`]
//! - [`seed_host_port::declaration`]
//! - [`seed_host_port::error`]
//! - [`seed_host_port::port`]
//! - [`seed_host_port::acceptance`]
//! - [`seed_host_port::call`]
//! - [`sidecar_stage_port::derivation_context`]
//! - [`sidecar_stage_port::declaration`]
//! - [`sidecar_stage_port::error`]
//! - [`sidecar_stage_port::port`]
//! - [`sidecar_stage_port::acceptance`]
//! - [`sidecar_stage_port::call`]
//! - [`signature_port::declaration`]
//! - [`signature_port::error`]
//! - [`signature_port::port`]
//! - [`signature_port::acceptance`]
//! - [`signature_port::call`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`storage_port::port`]
//! - [`storage_port::acceptance`]
//! - [`storage_port::call`]
//! - [`submission_port::declaration`]
//! - [`submission_port::error`]
//! - [`submission_port::port`]
//! - [`submission_port::acceptance`]
//! - [`submission_port::call`]
//! - [`transport_port::declaration`]
//! - [`transport_port::error`]
//! - [`transport_port::port`]
//! - [`transport_port::acceptance`]
//! - [`transport_port::call`]
//! - [`wallet_port::declaration`]
//! - [`wallet_port::error`]
//! - [`wallet_port::port`]
//! - [`wallet_port::acceptance`]
//! - [`wallet_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`at_rest_cipher_port::port_substitute`]",
    doc = "- [`clock_port::port_substitute`]",
    doc = "- [`idempotency_store_port::port_substitute`]"
)]
//!
//! This orchestrator execution folder sits above [`crate::error`], [`crate::plan_intake`], and [`crate::fold`] with zero `canonical-codec`, concrete-only algebraic-capability, concrete, or adapter dependencies, and owns the sole runtime execution entrypoint (`run_saga`) driving admitted `FoldedPlan` workflows flatly in topological order across all `46` upstream `*-port/call` entrypoints without nesting composition or invoking callbacks.
//! Every wall-clock timestamp and monotonic drain-deadline observation enters exclusively through direct synchronous `read_clock` in [`clock_port::call`] with no deadline (zero direct operating-system clock reads in any decision, deadline, or return value), while `Clock` stage invocations dispatch `is_read()` forms through `read_clock` and `ClockRequestForm::RetryBackoffWait` through future-returning `wait_clock_retry` in [`clock_port::call`]; run-level `IdempotencyScopeKind::SagaRun` progress checkpoints persist exclusively through `call_idempotency_store` in [`idempotency_store_port::call`] under monotonic `FencingToken` leases, and custody-protected single-use inputs staged for in-flight saga encryption seal and erase exclusively through `call_at_rest_cipher` in [`at_rest_cipher_port::call`].
//! Every runtime failure returns opaque `OrchestratorError` from [`crate::error`] preserving the triggering family's error (or `SagaRunnerInternalError` on runner-originated refusals) unchanged inside `trigger_source` for typed reference downcasting (`downcast_trigger_ref::<E>()`), attaching every failed reverse-topological compensation error in `compensation_failures` without masking the triggering failure, and returning every eligible unconsumed `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] by move across the failing stage and all unexecuted downstream DAG stages (yielding an empty recovery list on `ReplayedFailure`).
//!
//! Architectural surface and owned types (with zero production `Default` implementations, checked integer arithmetic on every production count or index conversion, zero `as` casts, `BTreeMap`/`BTreeSet` across all unordered closed-set collections, zero `Arc`/`Rc` handles on errors or single-use wrappers, zero lock guards across `.await`, and zero shared variant prefix or suffix across any multi-variant closed enum):
//! - Declared bounds:
//!   - `MAX_SAGA_STAGES: usize = MAX_FOLD_STAGES` (`128`, matching [`crate::fold`] so every admitted `FoldedPlan` fits within flat execution).
//!   - `MAX_SAGA_COMPENSABLE_STAGES: usize = MAX_SAGA_STAGE_PROGRESS_ENTRIES` (`64`, matching [`idempotency_store_port::declaration`] so every provisionally committed compensable stage fits within `SagaRunProgressRecord::compensable_stages`).
//!   - `MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE: usize = MAX_CUSTODY_SLOTS_PER_STAGE` (`64`, matching [`crate::fold`], while total queued inputs across a run are bounded by `MAX_RECOVERED_SINGLE_USE_INPUT_COUNT` (`256`) from [`crate::error`]).
//! - Closed-set identifiers (each deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`, declaring `ALL` in strictly ascending `Ord` order, and declaring total lowercase snake-case `const fn name(self) -> &'static str`):
//!   - `SagaExecutionPhase` (`ALL: [Self; 6]`): `Preflight` (`"preflight"`), `Forward` (`"forward"`), `DrainAbandoned` (`"drain_abandoned"`), `Compensation` (`"compensation"`), `Finalization` (`"finalization"`), and `LapsedReconciliation` (`"lapsed_reconciliation"`).
//!   - `SagaExecutionModeKind` (`ALL: [Self; 2]`): `Fresh` (`"fresh"`) and `ReconcileLapsed` (`"reconcile_lapsed"`).
//!   - `SagaCompletionStatus` (`ALL: [Self; 3]`): `Finished` (`"finished"`), `ConvergedCompleted` (`"converged_completed"`), and `ConvergedCompensated` (`"converged_compensated"`).
//!   - `SagaInternalFailureKind` (`ALL: [Self; 13]`): `MissingFamilyCallDeps` (`"missing_family_call_deps"`), `MissingStageInvocation` (`"missing_stage_invocation"`), `MissingCompensationInvocation` (`"missing_compensation_invocation"`), `MissingFinalizerInvocation` (`"missing_finalizer_invocation"`), `InvalidRunKeyScope` (`"invalid_run_key_scope"`), `MissingSagaCustodyConfig` (`"missing_saga_custody_config"`), `MissingAtRestCipherConfig` (`"missing_at_rest_cipher_config"`), `CompensableStageLimitExceeded` (`"compensable_stage_limit_exceeded"`), `QueuedSingleUseLimitExceeded` (`"queued_single_use_limit_exceeded"`), `DrainDeadlineElapsed` (`"drain_deadline_elapsed"`), `ClockTimestampDecode` (`"clock_timestamp_decode"`), `SagaProgressRecordBuild` (`"saga_progress_record_build"`), and `AlreadyEscalatedUnresolvable` (`"already_escalated_unresolvable"`).
//! - Secret-free uniquely owned runner-level error `SagaRunnerInternalError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error` with `source` returning `None`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, omitting `Default`):
//!   - `{ pub kind: SagaInternalFailureKind, pub phase: SagaExecutionPhase, pub stage_id: Option<StageId>, pub family: Option<OrchestratorFamilyIdentifier> }`, boxed unchanged into `OrchestratorError::trigger_source` or `CompensationStageFailure::source` whenever a failure originates in runner preflight, drain-deadline abandonment, clock receipt decode, custody-record construction, or missing stage dispatch wiring so callers recover it via `downcast_trigger_ref::<SagaRunnerInternalError>()` without per-family wrapper variants.
//! - Named collection, direct two-arm return, sendable future, and standalone function-pointer aliases (eliminating inline nested generics in signatures):
//!   - `StageInvocationMap<'a> = BTreeMap<StageId, StageCallInvocation<'a>>`, `StageOutputMap = BTreeMap<StageId, StageCallOutput>`, `QueuedSingleUseInputMap = BTreeMap<StageId, Vec<QueuedSingleUseInput>>` (each stage's `Vec` preserves deterministic caller slot-submission order across slots that may share a closed `SingleUseFormDescriptor`), `SagaRunnerReturn = Result<SagaRunOutput, OrchestratorError>`, `SagaRunnerFuture<'a> = Pin<Box<dyn Future<Output = SagaRunnerReturn> + Send + 'a>>`, and `RunSagaFn = for<'a> fn(&'a SagaRunnerDeps<'a>, SagaRunnerParams<'a>, SagaRunnerPayload<'a>) -> SagaRunnerFuture<'a>`.
//! - Closed `46`-family stage invocation union `StageCallInvocation<'a>` (move-only `!Clone`, `!Copy`, `Send + Sync + 'a`, custom form-descriptor-only `std::fmt::Debug` rendering family name and non-secret metadata without touching raw secret bytes, omitting `Default`, variants declared in strictly ascending `OrchestratorFamilyIdentifier::ALL` order, boxing composite `(params, payload)` pairs below `clippy::large_enum_variant`):
//!   - `ArtifactVerifier { params: Box<ArtifactVerifierCallParams>, payload: Box<ArtifactVerifierCallPayload> }`, `AtRestCipher { params: Box<AtRestCipherCallParams>, payload: Box<AtRestCipherPayload> }`, `Cas { params: Box<CasCallParams>, payload: Box<CasCallPayload> }`, `Chain { params: Box<ChainCallParams>, payload: Box<ChainCallPayload<'a>> }`, `ChainForms { params: Box<ChainFormsCallParams>, payload: Box<ChainFormsCallPayload> }`, `Cipher { params: Box<CipherCallParams>, payload: Box<CipherCallPayload> }`.
//!   - `ClaimStage { params: Box<ClaimStageCallParams>, payload: Box<ClaimStageCallPayload> }`, `ClaimVerifier { params: Box<ClaimVerifierCallParams>, payload: Box<ClaimVerifierPayload> }`, `Clock { params: Box<CallClockParams>, payload: Box<CallClockPayload> }`, `ConsumptionStage { params: Box<ConsumptionStageCallParams>, payload: Box<ConsumptionStagePayload> }`, `CredentialStore { params: Box<CredentialStoreCallParams>, payload: Box<CredentialStoreCallPayload> }`, `Custody { params: Box<CustodyCallParams>, payload: Box<CustodyCallPayload> }`.
//!   - `DeliveryStage { params: Box<DeliveryStageCallParams>, payload: Box<DeliveryStagePortPayload> }`, `Discovery { params: Box<DiscoveryCallParams>, payload: Box<DiscoveryCallPayload> }`, `Entropy { params: Box<EntropyCallParams>, payload: Box<EntropyPortPayload> }`, `Envelope { params: Box<EnvelopeCallParams>, payload: Box<EnvelopeCallPayload> }`, `Filesystem { params: Box<FilesystemCallParams>, payload: Box<FilesystemPortCallPayload> }`, `Firewall { params: Box<FirewallCallParams>, payload: Box<FirewallCallPayload> }`.
//!   - `FirstFinderStage { params: Box<FirstFinderStageCallParams>, payload: Box<FirstFinderStageCallPayload> }`, `Hashing { params: Box<HashingCallParams>, payload: Box<HashingPortPayload> }`, `IdempotencyStore { params: Box<IdempotencyStoreCallParams>, payload: Box<IdempotencyStoreCallPayload> }`, `Identity { params: Box<IdentityCallParams>, payload: Box<IdentityCallPayload> }`, `IdentityStage { params: Box<IdentityStageCallParams>, payload: Box<IdentityStagePayload> }`, `Ingest { params: Box<IngestCallParams>, payload: Box<IngestCallPayload> }`.
//!   - `InstallStage { params: Box<InstallStageCallParams>, payload: Box<InstallStagePortPayload> }`, `Ipc { params: Box<IpcCallParams>, payload: Box<IpcCallPayload> }`, `Kdf { params: Box<KdfCallParams>, payload: Box<KdfPayload> }`, `Kem { params: Box<KemCallParams>, payload: Box<KemCallPayload> }`, `Lifecycle { params: Box<LifecycleCallParams>, payload: Box<LifecyclePayload> }`, `OperatorEscalation { params: Box<OperatorEscalationCallParams>, payload: Box<OperatorEscalationCallPayload> }`.
//!   - `PackageHost { params: Box<PackageHostCallParams>, payload: Box<PackageHostCallPayload> }`, `PairingStage { params: Box<PairingStageCallParams>, payload: Box<PairingStagePayload> }`, `Payment { params: Box<PaymentCallParams>, payload: Box<PaymentCallPayload> }`, `PlatformPaths { params: Box<PlatformPathsCallParams>, payload: Box<PlatformPathsCallPayload> }`, `Proof { params: Box<DeliveryProofCallParams>, payload: Box<DeliveryProofCallPayload> }`, `PublishStage { params: Box<PublishStageCallParams>, payload: Box<PublishStagePayload> }`.
//!   - `PublisherProof { params: Box<PublisherProofCallParams>, payload: Box<PublisherProofCallPayload> }`, `Redirect { params: Box<RedirectCallParams>, payload: Box<RedirectExecutionPayload> }`, `ResolutionStage { params: Box<ResolutionStageCallParams>, payload: Box<ResolutionStagePayload> }`, `SeedHost { params: Box<SeedHostCallParams>, payload: Box<SeedHostCallPayload> }`, `SidecarStage { params: Box<SidecarStageCallParams>, payload: Box<SidecarStageCallPayload> }`, `Signature { params: Box<SignatureCallParams>, payload: Box<SignatureCallPayload> }`.
//!   - `Storage { params: Box<StorageCallParams>, payload: Box<StoragePayload> }`, `Submission { params: Box<SubmissionCallParams>, payload: Box<SubmissionPortPayload> }`, `Transport { params: Box<TransportCallParams>, payload: Box<TransportCallPayload> }`, and `Wallet { params: Box<WalletCallParams>, payload: Box<WalletCallPayload> }`.
//!   - Exposes `pub const fn family(&self) -> OrchestratorFamilyIdentifier` and `pub fn stage_idempotency_key(&self) -> Option<StageIdempotencyKey>` (projecting each variant's carried `StageIdempotencyKey`, widening `ExecutionStageIdempotencyKey::into_stage_idempotency_key` where applicable, and returning `None` solely when `ChainCallPayload::observation_context.stage_idempotency_key()` is `None`).
//! - Closed `46`-family stage output union `StageCallOutput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `std::fmt::Debug`, omitting `Default`, variants declared in strictly ascending `OrchestratorFamilyIdentifier::ALL` order, boxing each upstream output struct `Box<...>`):
//!   - `ArtifactVerifier(Box<ArtifactVerifierOutput>)`, `AtRestCipher(Box<AtRestCipherOutput>)`, `Cas(Box<CasOutput>)`, `Chain(Box<ChainCallOutput>)`, `ChainForms(Box<ChainFormsOutput>)`, `Cipher(Box<CipherOutput>)`, `ClaimStage(Box<ClaimStageOutput>)`, `ClaimVerifier(Box<ClaimVerifierOutput>)`, `Clock(Box<ClockTimestampProduct>)`, `ConsumptionStage(Box<ConsumptionStageOutput>)`, `CredentialStore(Box<CredentialStoreOutput>)`, `Custody(Box<CustodyFamilyOutput>)`.
//!   - `DeliveryStage(Box<DeliveryStageOutput>)`, `Discovery(Box<DiscoveryOutput>)`, `Entropy(Box<EntropyOutput>)`, `Envelope(Box<EnvelopeCallOutput>)`, `Filesystem(Box<FilesystemOutput>)`, `Firewall(Box<FirewallOutput>)`, `FirstFinderStage(Box<FirstFinderStageOutput>)`, `Hashing(Box<HashingOutput>)`, `IdempotencyStore(Box<IdempotencyStoreOutput>)`, `Identity(Box<IdentityPortOutput>)`, `IdentityStage(Box<IdentityStageOutput>)`, `Ingest(Box<IngestOutput>)`.
//!   - `InstallStage(Box<InstallStageOutput>)`, `Ipc(Box<IpcOutput>)`, `Kdf(Box<KdfOutput>)`, `Kem(Box<KemPortOutput>)`, `Lifecycle(Box<LifecycleFamilyOutput>)`, `OperatorEscalation(Box<OperatorEscalationOutput>)`, `PackageHost(Box<PackageHostOutput>)`, `PairingStage(Box<PairingStageOutput>)`, `Payment(Box<PaymentSettlementOutput>)`, `PlatformPaths(Box<DiscoveredPlatformPaths>)`, `Proof(Box<DeliveryProofOperationOutput>)`, `PublishStage(Box<PublishStageOutput>)`.
//!   - `PublisherProof(Box<PublisherProofVerdictProduct>)`, `Redirect(Box<RedirectOutput>)`, `ResolutionStage(Box<ResolutionStageOutput>)`, `SeedHost(Box<SeedHostOutput>)`, `SidecarStage(Box<SidecarStageOutput>)`, `Signature(Box<SignatureCallOutput>)`, `Storage(Box<StorageOutput>)`, `Submission(Box<SubmissionOutput>)`, `Transport(Box<TransportFamilyOutput>)`, and `Wallet(Box<WalletOutput>)`.
//!   - Exposes `pub const fn family(&self) -> OrchestratorFamilyIdentifier`.
//! - Collaborator container, runner configuration, execution-mode payload, and output records (omitting `Default` on every production struct):
//!   - `SagaFamilyCallDeps<'a>` (`Clone`, `Copy`, `Send + Sync`, custom secret-free `std::fmt::Debug` listing only the `OrchestratorFamilyIdentifier::name` spellings of populated `Some(...)` entries):
//!     - Holds `Option<&'a <Family>CallDeps>` for each of the `43` non-infrastructure upstream families (`artifact_verifier`, `cas`, `chain`, `chain_forms`, `cipher`, `claim_stage`, `claim_verifier`, `consumption_stage`, `credential_store`, `custody`, `delivery_stage`, `discovery`, `entropy`, `envelope`, `filesystem: Option<&'a CallFilesystemDeps<'a>>`, `firewall`, `first_finder_stage`, `hashing`, `identity`, `identity_stage`, `ingest`, `install_stage: Option<&'a InstallStageCallDeps<'a>>`, `ipc`, `kdf`, `kem`, `lifecycle`, `operator_escalation`, `package_host`, `pairing_stage`, `payment`, `platform_paths`, `proof: Option<&'a DeliveryProofCallDeps>`, `publish_stage`, `publisher_proof`, `redirect`, `resolution_stage`, `seed_host`, `sidecar_stage`, `signature`, `storage`, `submission: Option<&'a SubmissionCallDeps<'a>>`, `transport`, and `wallet`).
//!     - Exposes `pub fn empty(params: EmptySagaFamilyCallDepsParams) -> Self` (fieldless `EmptySagaFamilyCallDepsParams {}`) for least-authority plan wiring so callers populate strictly the families their admitted `FoldedPlan` invokes.
//!   - `SagaRunnerDeps<'a>` (`Clone`, `Copy`, `Send + Sync`, custom secret-free `std::fmt::Debug` reporting `clock`, `has_idempotency_store`, `has_at_rest_cipher`, and `family_calls` registered families):
//!     holds `pub clock: &'a CallClockDeps`, `pub idempotency_store: Option<&'a IdempotencyStoreCallDeps>`, `pub at_rest_cipher: Option<&'a AtRestCipherCallDeps>`, and `pub family_calls: SagaFamilyCallDeps<'a>`.
//!     Rationale: `clock` is always invoked for deterministic wall-clock timestamps and monotonic drain-deadline checks; `idempotency_store` and `at_rest_cipher` are `Option` so non-compensable plans without in-flight custody encryption wire zero unused custody collaborators while compensable plans, lapsed-saga reconciliation, and in-flight single-use custody encryption require `Some(...)` and refuse `None` fail-closed.
//!   - `SagaClockConfig` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: ClockIdentifier, pub wall_clock_scope: ClockAuthorityScope, pub monotonic_scope: ClockAuthorityScope }`), `SagaCustodyConfig` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub store_identifier: IdempotencyStoreIdentifier, pub store_plan_params: IdempotencyStorePlanParams, pub record_version: SettlementOutcomeRecordVersion }`), `SagaAtRestCustodyConfig` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub cipher_identifier: AtRestCipherIdentifier, pub seal_plan_params: AtRestCipherPlanParams, pub erase_plan_params: AtRestCipherPlanParams, pub context_form: AtRestContextFormDescriptor, pub holder_principal: PrincipalId, pub input_fingerprint: InputFingerprint }`), and `SagaDrainDeadline` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub deadline_monotonic_millis: u64 }`).
//!   - `SagaRunnerParams<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub folded_plan: &'a FoldedPlan, pub run_idempotency_key: StageIdempotencyKey, pub clock_config: SagaClockConfig, pub saga_custody: Option<SagaCustodyConfig>, pub at_rest_custody: Option<SagaAtRestCustodyConfig>, pub drain_deadline: Option<SagaDrainDeadline> }`).
//!   - `QueuedSingleUseInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, custom form-descriptor-only `std::fmt::Debug` rendering `slot_name`, `custody_slot_index`, `encrypt_in_flight`, and `wrapper.form_descriptor()` alone without touching raw bytes; `{ pub slot_name: SlotName, pub custody_slot_index: u16, pub encrypt_in_flight: bool, pub wrapper: SingleUseWrapper }`).
//!   - `FreshSagaRunInput<'a>` (move-only `!Clone`, `!Copy`, `Send + Sync + 'a`, form-descriptor-only `Debug`; `{ pub forward_invocations: StageInvocationMap<'a>, pub compensation_invocations: StageInvocationMap<'a>, pub finalizer_invocations: StageInvocationMap<'a>, pub queued_single_use_inputs: QueuedSingleUseInputMap }`), `ReconcileLapsedSagaInput<'a>` (move-only `!Clone`, `!Copy`, `Send + Sync + 'a`, form-descriptor-only `Debug`; `{ pub compensation_invocations: StageInvocationMap<'a>, pub finalizer_invocations: StageInvocationMap<'a> }`), `SagaExecutionMode<'a>` (`FreshRun(Box<FreshSagaRunInput<'a>>)`, `ReconcileLapsed(Box<ReconcileLapsedSagaInput<'a>>)`, exposing `pub const fn kind(&self) -> SagaExecutionModeKind`), and `SagaRunnerPayload<'a>` (`{ pub mode: SagaExecutionMode<'a> }`).
//!   - `SagaRunOutput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`; `{ pub plan_name: PlanName, pub run_idempotency_key: StageIdempotencyKey, pub completion_status: SagaCompletionStatus, pub active_fencing_token: Option<FencingToken>, pub final_progress: Option<SagaRunProgressRecord>, pub stage_outputs: StageOutputMap, pub compensation_outputs: StageOutputMap, pub finalizer_outputs: StageOutputMap, pub custody_commit_receipts: Vec<SingleUseCommitReceipt>, pub erasure_receipts: Vec<AtRestErasureReceiptProduct>, pub started_at_unix_millis: u64, pub completed_at_unix_millis: u64 }`).
//! - Primary standalone four-slot entrypoint `run_saga<'a>(deps: &'a SagaRunnerDeps<'a>, params: SagaRunnerParams<'a>, payload: SagaRunnerPayload<'a>) -> SagaRunnerFuture<'a>` (`RunSagaFn`):
//!   - Reports zero telemetry (zero `tracing` or `telemetry-capture` dependencies; adapters alone report telemetry) and holds zero lock guard across `.await`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned production struct (`EmptySagaFamilyCallDepsParams`, `SagaRunnerInternalError`, `SagaFamilyCallDeps<'a>`, `SagaRunnerDeps<'a>` taking handed `&'a CallClockDeps`, `SagaClockConfig`, `SagaCustodyConfig`, `SagaAtRestCustodyConfig`, `SagaDrainDeadline`, `SagaRunnerParams<'a>` taking handed `&'a FoldedPlan`, `QueuedSingleUseInput`, `FreshSagaRunInput<'a>`, `ReconcileLapsedSagaInput<'a>`, `SagaRunnerPayload<'a>`, and `SagaRunOutput`), with zero enum builders on closed enums (`SagaExecutionPhase`, `SagaExecutionModeKind`, `SagaCompletionStatus`, `SagaInternalFailureKind`, `SagaExecutionMode`, `StageCallInvocation`, `StageCallOutput`).
//!   - Standalone function mock `mock_run_saga` implementing `RunSagaFn` with identical signature and zero extra parameters or hidden call-recording state, resolving immediately to `Ok(build_saga_run_output(Default::default()))`.
//!   - Stateful in-folder integration tests execute over `clock_port::port_substitute`, `idempotency_store_port::port_substitute`, and `at_rest_cipher_port::port_substitute` with zero mock variants added to any production identifier.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `XA-04@v4`
//! - `SI-10`
//! - `XA-10@v3`
//! - `NF-R13`
//!
//! Branches (`SagaExecutionPhase`, `SagaExecutionModeKind`, `SagaCompletionStatus`, and `SagaInternalFailureKind` canonical `Ord`, `ALL`, and `name`):
//! - `BRANCH-CLOSED-SET-ORDER-AND-SPELLING`: Condition: `ALL` across `SagaExecutionPhase`, `SagaExecutionModeKind`, `SagaCompletionStatus`, and `SagaInternalFailureKind` is inspected across adjacent pairs, `BTreeSet` insertion, and `name(self)`.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` order, and exhaustive `match` on `name(self)` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and every `name(self)` returns its distinct static spelling.
//!
//! Branches (`SagaRunnerInternalError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-INTERNAL-ERROR-DISPLAY-AND-SOURCE`: Condition: any `SagaRunnerInternalError` value is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: formats `self.kind.name()`, `self.phase.name()`, optional `StageId`, and optional `OrchestratorFamilyIdentifier::name` without emitting raw secret bytes or bypass guidance, and reports zero inner cause.
//!   Dependency: `SagaInternalFailureKind::name`, `SagaExecutionPhase::name`, `OrchestratorFamilyIdentifier::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free attribution diagnostics returning `std::fmt::Result` and returns `None` from `Error::source`.
//!
//! Branches (`SagaExecutionMode::kind`, `StageCallInvocation::family`, `StageCallInvocation::stage_idempotency_key`, and `StageCallOutput::family`):
//! - `BRANCH-EXECUTION-MODE-AND-IO-PROJECTIONS`: Condition: `SagaExecutionMode::kind` is queried on `FreshRun` or `ReconcileLapsed`, `StageCallInvocation::family` / `StageCallOutput::family` is queried across all `46` closed family variants, or `StageCallInvocation::stage_idempotency_key` is queried across all `46` variants (including `Chain` with `Some(key)` and `None`).
//!   Decision: exhaustive `match` maps `FreshRun` to `SagaExecutionModeKind::Fresh` and `ReconcileLapsed` to `SagaExecutionModeKind::ReconcileLapsed`, projects each of the `46` invocation and output variants to its owning `OrchestratorFamilyIdentifier`, and extracts `Option<StageIdempotencyKey>` (widening `ExecutionStageIdempotencyKey::into_stage_idempotency_key` where carried).
//!   Dependency: `ExecutionStageIdempotencyKey::into_stage_idempotency_key` in [`boundary_wrappers::idempotency_primitives`] and `ChainReadObservationContext::stage_idempotency_key` in [`chain_port::ledger_views`].
//!   Outcome: returns the exact `SagaExecutionModeKind`, `OrchestratorFamilyIdentifier`, or `Option<StageIdempotencyKey>`.
//!
//! Branches (`SagaFamilyCallDeps::empty`, `SagaFamilyCallDeps::fmt`, `SagaRunnerDeps::fmt`, `QueuedSingleUseInput::fmt`, and `StageCallInvocation::fmt` for `std::fmt::Debug`):
//! - `BRANCH-DEPS-AND-CUSTODY-SECRET-FREE-DEBUG`: Condition: `SagaFamilyCallDeps::empty` constructs an all-`None` registry, or `SagaFamilyCallDeps`, `SagaRunnerDeps`, `QueuedSingleUseInput`, or `StageCallInvocation` is formatted via `std::fmt::Debug`.
//!   Decision: `empty` initializes all `43` `Option` collaborator slots to `None` with zero runtime checks; `Debug` renders only registered `OrchestratorFamilyIdentifier::name` spellings, `slot_name`, `custody_slot_index`, `encrypt_in_flight`, and `SingleUseWrapper::form_descriptor()` without exposing raw secret bytes or requiring `Debug` on trait objects.
//!   Dependency: `OrchestratorFamilyIdentifier::name`, `SingleUseWrapper::form_descriptor`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns an empty `SagaFamilyCallDeps` or writes secret-free `Debug` output returning `std::fmt::Result`.
//!
//! Branches (`run_saga`):
//! - `BRANCH-RUN-INVALID-RUN-KEY-SCOPE`:
//!   Condition: `params.run_idempotency_key.scope_kind() != IdempotencyScopeKind::SagaRun` (under either `FreshRun` or `ReconcileLapsed`).
//!   Decision: fails closed before any clock, store, cipher, or stage dispatch, constructing `SagaRunnerInternalError { kind: InvalidRunKeyScope, phase: Preflight, .. }` and returning all `FreshRun` queued single-use inputs as `RecoveredInputOrigin::UnexecutedDownstreamStage` inside `OrchestratorError` (`PreEffectFailure`, `run_idempotency_key: None` because `OrchestratorError::try_new` rejects non-`SagaRun` run keys).
//!   Dependency: `StageIdempotencyKey::scope_kind` and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` (`PreEffectFailure`, `downcast_trigger_ref::<SagaRunnerInternalError>()` matching `InvalidRunKeyScope`, all queued single-use wrappers recovered by move).
//! - `BRANCH-RUN-PREFLIGHT-BOUNDS-OR-CUSTODY-CONFIG-REFUSED`:
//!   Condition: `params.run_idempotency_key.scope_kind() == IdempotencyScopeKind::SagaRun`, and under `FreshRun` either `params.folded_plan.compensable_stage_order().len() > MAX_SAGA_COMPENSABLE_STAGES` (`64`), any stage's queued single-use count exceeds `MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE` (`64`), total queued single-use inputs exceed `MAX_RECOVERED_SINGLE_USE_INPUT_COUNT` (`256`), `params.folded_plan.has_compensable_stages()` with `deps.idempotency_store.is_none() || params.saga_custody.is_none()`, or any queued input has `encrypt_in_flight == true` with `deps.at_rest_cipher.is_none() || params.at_rest_custody.is_none()`, OR under `ReconcileLapsed` `deps.idempotency_store.is_none() || params.saga_custody.is_none()`.
//!   Decision: refuses execution before any side effect, boxing the matching `SagaRunnerInternalError` (`CompensableStageLimitExceeded`, `QueuedSingleUseLimitExceeded`, `MissingSagaCustodyConfig`, or `MissingAtRestCipherConfig`), recovering up to `MAX_RECOVERED_SINGLE_USE_INPUT_COUNT` queued single-use inputs by move (`UnexecutedDownstreamStage`, truncating only when the caller itself exceeded `MAX_RECOVERED_SINGLE_USE_INPUT_COUNT` so `OrchestratorError::try_new` never fails).
//!   Dependency: `FoldedPlan::{compensable_stage_order, has_compensable_stages}`, `usize::checked_add`, and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` (`PreEffectFailure`, `downcast_trigger_ref::<SagaRunnerInternalError>()` matching the violated invariant).
//! - `BRANCH-RUN-CLOCK-FAILURE-OR-DECODE-REFUSED`:
//!   Condition: preflight checks pass, and a direct synchronous `read_clock` invocation (`ClockRequestForm::WallClockSample` or `ClockRequestForm::MonotonicSample`, with no deadline) returns `Err(clock_err)` or a `ClockTimestampProduct` failing `decode_receipt`.
//!   Decision: preserves `clock_err` unchanged (or `SagaRunnerInternalError { kind: ClockTimestampDecode, .. }` on decode failure) in `OrchestratorError::trigger_source`; if zero compensable stages have provisionally committed, returns `PreEffectFailure` recovering all queued single-use inputs, and if provisional commits exist (during forward, compensation, or finalization), preserves the unsettled saga record without renewing its lease and returns `AmbiguousInFlightFailure` with only `UnexecutedDownstreamStage` queued inputs.
//!   Dependency: `read_clock` in [`clock_port::call`], `ClockTimestampProduct::decode_receipt` in [`clock_port::declaration`], and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` preserving `ClockError` or `SagaRunnerInternalError` for typed reference downcasting and recovering all disposition-eligible queued single-use wrappers.
//! - `BRANCH-RUN-SAGA-INITIAL-GRANT-OR-CHECKPOINT-FAILED`:
//!   Condition: `FreshRun` has compensable stages (`params.folded_plan.has_compensable_stages()`), and `call_idempotency_store` (`SagaCheckpointTransition::InitialGrant` ahead of forward execution, or `SagaCheckpointTransition::FencedUpdate` after a provisional commit or lifecycle transition) returns `Err(store_err)`.
//!   Decision: maps `store_err` via `IdempotencyStoreError::disposition`, `refusal_detail`, and lossless `split_unconsumed_single_use_inputs` (extracting `ReplayedFailure` `ObservedSettlementOutcome` when present), preserves `error_without_inputs` unchanged in `OrchestratorError::trigger_source` for `downcast_trigger_ref::<IdempotencyStoreError>()`, and recovers all disposition-eligible queued single-use inputs (empty on `ReplayedFailure`; `UnexecutedDownstreamStage` alone when post-effect or ambiguous in-flight).
//!   Dependency: `call_idempotency_store` in [`idempotency_store_port::call`], `IdempotencyStoreError::split_unconsumed_single_use_inputs` in [`idempotency_store_port::error`], `SagaRunProgressRecord::{from_initial_run, try_new}` in [`idempotency_store_port::declaration`], and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` preserving `IdempotencyStoreError` intact with all eligible single-use inputs recovered by move.
//! - `BRANCH-RUN-AT-REST-CUSTODY-SEAL-REFUSED`:
//!   Condition: `FreshRun` holds one or more `QueuedSingleUseInput` entries with `encrypt_in_flight == true`, and `call_at_rest_cipher` (`AtRestCipherOperation::Seal` over `InFlightLeaseContextView`) returns `Err(cipher_err)` (such as refusing `SecretCustodyClass::MemoryOnly` material under `CR-07`).
//!   Decision: calls `cipher_err.split_unconsumed_input()` to extract any raw `SingleUseWrapper` (`AtRestCustodySubject::SingleUseBuffer`) intact by move alongside all remaining unsealed queued inputs, preserves the stripped `AtRestCipherError` unchanged in `OrchestratorError::trigger_source`, and checkpoints `CompensatedAborted` (`Clear`) if an initial saga grant was already opened (zero stages have executed).
//!   Dependency: `call_at_rest_cipher` in [`at_rest_cipher_port::call`], `AtRestCipherError::split_unconsumed_input` in [`at_rest_cipher_port::error`], `AtRestAssociatedDataContext::try_new` in [`at_rest_cipher_port::declaration`], and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` preserving `AtRestCipherError` for `downcast_trigger_ref::<AtRestCipherError>()` and recovering all unconsumed single-use wrappers by move.
//! - `BRANCH-RUN-DRAIN-DEADLINE-ABANDONED-PRE-EFFECT`:
//!   Condition: `params.drain_deadline` is `Some(deadline)`, `read_clock` (`MonotonicSample`) observes `monotonic_millis >= deadline.deadline_monotonic_millis` ahead of dispatching a forward stage, and zero compensable stages have provisionally committed (`NF-R13`).
//!   Decision: abandons execution immediately without dispatching the stage and without renewing any lease (`RenewStageLease` is never called), constructing `OrchestratorError` with `PreEffectFailure`, `SagaRunnerInternalError { kind: DrainDeadlineElapsed, phase: DrainAbandoned, .. }`, the unstarted stage's queued inputs as `TriggeringStage`, and all remaining downstream stages' queued inputs as `UnexecutedDownstreamStage`.
//!   Dependency: `read_clock` in [`clock_port::call`] and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` (`PreEffectFailure`, `InspectTriggeringStageAndRetryWithRecoveredInputs`, all unconsumed single-use inputs recovered by move, zero lease renewal).
//! - `BRANCH-RUN-DRAIN-DEADLINE-ABANDONED-IN-FLIGHT`:
//!   Condition: `params.drain_deadline` is `Some(deadline)`, `read_clock` (`MonotonicSample`) observes `monotonic_millis >= deadline.deadline_monotonic_millis` while at least one compensable stage is provisionally committed in-flight (`NF-R13`, during forward execution, compensation, or finalization).
//!   Decision: abandons unsettled work immediately without renewing the `SagaRun` lease or any stage lease so the unsettled `SagaRunProgressRecord` lapses cleanly to `plan-orchestrator/completer`, and returns `OrchestratorError` with `AmbiguousInFlightFailure` (yielding `OrchestratorRecoveryAction::AwaitLapsedLeaseReconciliation`), preserving any already-recorded `compensation_failures` and recovering strictly `UnexecutedDownstreamStage` queued single-use inputs by move.
//!   Dependency: `read_clock` in [`clock_port::call`] and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` (`AmbiguousInFlightFailure`, `AwaitLapsedLeaseReconciliation` when `compensation_failures` is empty, unsettled saga lease left unrenewed to lapse to `completer`).
//! - `BRANCH-RUN-MISSING-STAGE-DEPS-OR-INVOCATION`:
//!   Condition: while walking `params.folded_plan.topological_stage_order()` in `FreshRun`, either `forward_invocations.remove(stage_id)` is `None`, the invocation's `family()` disagrees with `folded_stage.family()`, or the stage's family collaborator handle in `deps` is `None`.
//!   Decision: treats the missing invocation or family dependency as a `PreEffectFailure` (`SagaRunnerInternalError { kind: MissingStageInvocation | MissingFamilyCallDeps, phase: Forward, stage_id: Some(stage_id), family: Some(folded_stage.family()) }`), runs reverse-topological compensation over any already provisionally committed compensable stages, and returns `Err(OrchestratorError)` recovering the target stage's queued inputs (`TriggeringStage`) and all remaining downstream stages' queued inputs (`UnexecutedDownstreamStage`).
//!   Dependency: `FoldedPlan::{topological_stage_order, stage, reverse_compensable_stage_order}`, `StageCallInvocation::family`, and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` (`PreEffectFailure`, compensated provisional stages where present, all unconsumed single-use inputs recovered by move).
//! - `BRANCH-RUN-STAGE-FAILED-NO-PROVISIONAL-COMMITS`:
//!   Condition: dispatching a stage in `params.folded_plan.topological_stage_order()` across its owning upstream `*-port/call` entrypoint (exhaustive `46`-family dispatch covering sync `call_chain_forms`, `call_cipher`, `call_hashing`, `call_kdf`, sync `read_clock` for `is_read()` clock forms, async `wait_clock_retry` for `RetryBackoffWait` clock forms, and the `41` other async `call_*` / `invoke_firewall` / `invoke_pairing_stage` entrypoints) returns `Err(family_err)`, and zero compensable stages have provisionally committed.
//!   Decision: classifies `family_err` into `(OrchestratorFailureDisposition, Option<ObservedSettlementOutcome>)` (mapping `ReplayedFailure` carrying an `ObservedSettlementOutcome` or `ObservedSettlement` `SettlementOutcomeEnvelope` to `OrchestratorFailureDisposition::ReplayedFailure`, and all live errors to their matching `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`).
//!   On `ValueRefusal`/`PreEffectFailure`, extracts raw `SingleUseWrapper`s as `TriggeringStage` from all `16` upstream families exposing lossless split or decompose-and-reconstruct recovery while boxing `family_err` unchanged into `trigger_source`, alongside the failing stage's own unsealed `queued_single_use_inputs` as `TriggeringStage`: direct splits via `ArtifactVerifierError::split_unconsumed_single_use_ticket`, `AtRestCipherError::split_unconsumed_input` (`SingleUseBuffer`), `CasError::into_recovery_split`, `FilesystemError::into_parts` (`single_use_wrappers`), `IdempotencyStoreError::split_unconsumed_single_use_inputs` (`raw_wrappers`), and `RedirectError::take_unconsumed_single_use`;
//!   and lossless decompose-and-reconstruct via `ChainFormsError::into_parts` (`BoundaryWrapper`), `CustodyError::into_parts` (`single_use_wrappers`), `HashingError::into_parts`, `IngestError::decompose` (`unconsumed_single_use_inputs`), `KdfError::into_parts` (`SecretMaterial`), `PackageHostError::into_parts`, `PairingStageError::into_parts` (`QrRootWrap`, `CommitRevealRootWrap`, `ReaderUnwrap`), `SidecarStageError::into_parts` (`CapsuleCoins`), `StorageError::into_parts` (`BoundaryWrapper`), and `WalletError::into_parts` (`unconsumed_presence_ticket`).
//!   Drains all remaining downstream stages' queued single-use inputs as `UnexecutedDownstreamStage` on non-`ReplayedFailure` (dropping all recovered inputs empty on `ReplayedFailure`), checkpoints `CompensatedAborted` (`Clear`) and erases any sealed in-flight custody ciphertexts (`CompensationPurged`) if an initial saga grant was opened, and returns `Err(OrchestratorError)`.
//!   Dependency: all `46` upstream `*-port/call` entrypoints (including `read_clock` and `wait_clock_retry`), upstream family `error` disposition/split methods, `call_idempotency_store`, `call_at_rest_cipher`, and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` preserving `family_err` unchanged for `downcast_trigger_ref::<E>()`, empty `compensation_failures`, and exact disposition-governed single-use move recovery (zero wrappers on `ReplayedFailure`).
//! - `BRANCH-RUN-STAGE-FAILED-COMPENSATED-CLEANLY`:
//!   Condition: a post-admission stage fails in `FreshRun` after one or more `Compensable` stages provisionally committed, and executing wired compensations in exact `params.folded_plan.reverse_compensable_stage_order()` (filtered to provisionally committed stages, each marked `CompensationInFlight` then `Compensated` via fenced `CheckpointSagaRun` updates) succeeds for every provisionally committed stage within any configured `drain_deadline`.
//!   Decision: transitions `SagaRunProgressRecord` to `CompensatingReverse`, drives each wired compensation flatly through its upstream `*-port/call` entrypoint under its derived `IdempotencyScopeKind::SagaCompensation` key, checkpoints `SagaRunLifecycleState::CompensatedAborted` (`SagaEscalationState::Clear`), erases any sealed in-flight custody ciphertexts (`AtRestErasureReason::CompensationPurged`), and builds `OrchestratorError` preserving the triggering stage's unchanged `trigger_source`, disposition, optional `ObservedSettlementOutcome`, empty `compensation_failures`, and all disposition-eligible recovered single-use inputs.
//!   Dependency: `FoldedPlan::reverse_compensable_stage_order`, `StageIdempotencyKey::derive_child`, `call_idempotency_store`, `call_at_rest_cipher`, all `46` upstream `*-port/call` entrypoints, and `OrchestratorError::try_new`.
//!   Outcome: persists `CompensatedAborted` (`Clear`) and returns `Err(OrchestratorError)` preserving the triggering failure unchanged with empty `compensation_failures` and exact single-use recovery.
//! - `BRANCH-RUN-STAGE-FAILED-WITH-COMPENSATION-FAILURES`:
//!   Condition: a post-admission stage fails in `FreshRun` after one or more `Compensable` stages provisionally committed, and at least one reverse-topological compensation is missing its invocation/deps (`MissingCompensationInvocation` / `MissingFamilyCallDeps`) or returns `Err(comp_err)` from its upstream `*-port/call` entrypoint.
//!   Decision: records each failed compensation as a `CompensationStageFailure` (validated with `IdempotencyScopeKind::SagaCompensation`, bounded to `MAX_COMPENSATION_FAILURE_COUNT` (`256`), preserving `comp_err` unchanged for `downcast_compensation_ref::<E>()` and `downcast_compensation_for_stage_ref::<E>()`), marks that stage `CompensationUnresolvable` and checkpoints `SagaRunLifecycleState::EscalatedUnresolvable` (`SagaEscalationState::PendingOperatorAlert`) via fenced `CheckpointSagaRun`, continues compensating every remaining earlier provisionally committed stage in reverse topological order without masking the triggering error, and returns `Err(OrchestratorError)` carrying the triggering `trigger_source`, all ordered `compensation_failures` (automatically projecting `OrchestratorRecoveryAction::EscalateToOperatorForReconciliation`), and all disposition-eligible recovered single-use inputs.
//!   Dependency: `FoldedPlan::reverse_compensable_stage_order`, `CompensationStageFailure::try_new`, `call_idempotency_store`, all `46` upstream `*-port/call` entrypoints, and `OrchestratorError::try_new`.
//!   Outcome: persists `EscalatedUnresolvable` (`PendingOperatorAlert`) and returns `Err(OrchestratorError)` preserving both the triggering error and every compensation error in reverse-topological order.
//! - `BRANCH-RUN-FINALIZER-FAILED`:
//!   Condition: all refusal-capable stages in `FreshRun` succeed (so rollback is no longer applicable), `SagaRunProgressRecord` enters `Finalizing`, and a provisionally committed compensable stage's wired finalizer in `params.folded_plan.compensable_stage_order()` is missing its invocation/deps (`MissingFinalizerInvocation` / `MissingFamilyCallDeps`) or returns `Err(fin_err)`.
//!   Decision: leaves the `SagaRunProgressRecord` at `Finalizing` with that stage in `FinalizerInFlight` so `plan-orchestrator/completer` can reconcile remaining finalizers after lease lapse, preserves `fin_err` unchanged in `OrchestratorError::trigger_source` under `SettledPostEffectFailure` (or `ReplayedFailure` if `fin_err` is a `ReplayedFailure` carrying `ObservedSettlementOutcome`, and never invoking reverse compensation after all refusal-capable stages succeeded), and recovers any remaining `UnexecutedDownstreamStage` queued single-use inputs on non-`ReplayedFailure`.
//!   Dependency: `FoldedPlan::compensable_stage_order`, `StageIdempotencyKey::derive_child`, `call_idempotency_store`, all `46` upstream `*-port/call` entrypoints, and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` attributing the failing finalizer stage with `fin_err` recoverable via `downcast_trigger_ref::<E>()`.
//! - `BRANCH-RUN-FRESH-COMPLETED`:
//!   Condition: every stage in `params.folded_plan.topological_stage_order()` succeeds (including zero-stage plans, non-compensable plans, and compensable plans whose wired finalizers all succeed in `params.folded_plan.compensable_stage_order()` once all refusal-capable stages pass).
//!   Decision: transitions `SagaRunProgressRecord` to `SagaRunLifecycleState::Completed` (`SagaEscalationState::Clear`) via fenced `CheckpointSagaRun` when compensable stages exist, erases any sealed in-flight custody ciphertexts via `call_at_rest_cipher` (`AtRestErasureReason::Claimed`), samples `completed_at_unix_millis` via direct synchronous `read_clock`, and returns `Ok(SagaRunOutput)` with zero telemetry reporting.
//!   Dependency: `FoldedPlan::{topological_stage_order, compensable_stage_order}`, `read_clock`, `call_idempotency_store`, `call_at_rest_cipher`, and all `46` upstream `*-port/call` entrypoints.
//!   Outcome: returns `Ok(SagaRunOutput)` carrying `SagaCompletionStatus::Finished`, all `stage_outputs`, `finalizer_outputs`, `custody_commit_receipts`, `erasure_receipts`, `active_fencing_token`, `final_progress`, and clock-issued timestamps.
//! - `BRANCH-RUN-RECONCILE-LAPSED-RECLAIM-FAILED-OR-ALREADY-ESCALATED`:
//!   Condition: `payload.mode` is `SagaExecutionMode::ReconcileLapsed`, and either `call_idempotency_store` (`SagaCheckpointTransition::ReclaimLapsed`) returns `Err(store_err)` (such as `LiveLeaseConflict` or `RecordNotFound`) or the reclaimed `SagaRunProgressRecord` is already in `SagaRunLifecycleState::EscalatedUnresolvable`.
//!   Decision: preserves `store_err` unchanged (or `SagaRunnerInternalError { kind: AlreadyEscalatedUnresolvable, phase: LapsedReconciliation, .. }` under `SettledPostEffectFailure`) inside `OrchestratorError::trigger_source` with zero queued single-use inputs so `plan-orchestrator/completer` handles lease conflict deferral or escalates unresolvable records via `operator-escalation-port/call`.
//!   Dependency: `call_idempotency_store` in [`idempotency_store_port::call`] and `OrchestratorError::try_new`.
//!   Outcome: returns `Err(OrchestratorError)` preserving `IdempotencyStoreError` or `SagaRunnerInternalError` intact.
//! - `BRANCH-RUN-RECONCILE-LAPSED-ALREADY-SETTLED`:
//!   Condition: `payload.mode` is `SagaExecutionMode::ReconcileLapsed`, and the reclaimed `SagaRunProgressRecord` is already in `SagaRunLifecycleState::Completed` or `SagaRunLifecycleState::CompensatedAborted`.
//!   Decision: returns idempotently without re-invoking any stage, compensation, or finalizer, mapping `Completed` to `SagaCompletionStatus::ConvergedCompleted` and `CompensatedAborted` to `SagaCompletionStatus::ConvergedCompensated` with zero telemetry reporting.
//!   Dependency: `call_idempotency_store` and `read_clock`.
//!   Outcome: returns `Ok(SagaRunOutput)` carrying the reclaimed `active_fencing_token`, `final_progress`, and zero redundant stage calls.
//! - `BRANCH-RUN-RECONCILE-LAPSED-COMPENSATION-CONVERGED-OR-ESCALATED`:
//!   Condition: `payload.mode` is `SagaExecutionMode::ReconcileLapsed`, and the reclaimed `SagaRunProgressRecord` is in `SagaRunLifecycleState::ExecutingForward` or `SagaRunLifecycleState::CompensatingReverse`.
//!   Decision: transitions to `CompensatingReverse` under the reclaimed `active_fencing_token`, walks remaining `ProvisionallyCommitted` and `CompensationInFlight` entries in reverse topological order (skipping already `Compensated` entries and checking `drain_deadline` via `read_clock` ahead of each step without renewing the reclaimed lease on deadline breach), invoking each wired compensation flatly through its upstream `*-port/call` entrypoint; if all succeed, checkpoints `CompensatedAborted` (`Clear`) and returns `Ok(SagaRunOutput)` with `SagaCompletionStatus::ConvergedCompensated`; if any compensation fails or is missing, marks `CompensationUnresolvable` and checkpoints `EscalatedUnresolvable` (`PendingOperatorAlert`), continues compensating earlier entries, and returns `Err(OrchestratorError)` carrying the recorded `CompensationStageFailure`s.
//!   Dependency: `FoldedPlan::reverse_compensable_stage_order`, `call_idempotency_store`, `read_clock`, all `46` upstream `*-port/call` entrypoints, `CompensationStageFailure::try_new`, and `OrchestratorError::try_new`.
//!   Outcome: returns `Ok(SagaRunOutput)` (`ConvergedCompensated`) on clean rollback convergence, or `Err(OrchestratorError)` (`EscalateToOperatorForReconciliation`) with every failed compensation preserved for `plan-orchestrator/completer`.
//! - `BRANCH-RUN-RECONCILE-LAPSED-FINALIZATION-CONVERGED-OR-FAILED`:
//!   Condition: `payload.mode` is `SagaExecutionMode::ReconcileLapsed`, and the reclaimed `SagaRunProgressRecord` is in `SagaRunLifecycleState::Finalizing`.
//!   Decision: walks remaining `ProvisionallyCommitted` and `FinalizerInFlight` entries in forward topological order (`params.folded_plan.compensable_stage_order()`, skipping already `Finalized` entries and checking `drain_deadline` via `read_clock` ahead of each step without renewing the reclaimed lease on deadline breach), invoking each wired finalizer flatly through its upstream `*-port/call` entrypoint; if all succeed, checkpoints `Completed` (`Clear`) and returns `Ok(SagaRunOutput)` with `SagaCompletionStatus::ConvergedCompleted`; if a finalizer fails or is missing, preserves the failing error in `OrchestratorError` (`SettledPostEffectFailure`) for `plan-orchestrator/completer`.
//!   Dependency: `FoldedPlan::compensable_stage_order`, `call_idempotency_store`, `read_clock`, all `46` upstream `*-port/call` entrypoints, and `OrchestratorError::try_new`.
//!   Outcome: returns `Ok(SagaRunOutput)` (`ConvergedCompleted`) on clean finalizer convergence, or `Err(OrchestratorError)` attributing the failing finalizer stage.

mod clock_and_custody;
mod custody_sealing;
mod dispatch;
mod dispatch_a_e;
mod dispatch_f_o;
mod dispatch_p_w;
mod error_map_a_e;
mod error_map_f_o;
mod error_map_p_w;
mod error_map_s_w;
mod identifiers;
mod interface;
mod interface_deps;
mod interface_io;
mod io_projections;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_deps;
mod runner_fresh;
mod runner_fresh_final;
mod runner_fresh_helpers;
mod runner_reconcile;
mod runner_reconcile_final;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_fresh_execution_and_comp;
#[cfg(test)]
mod test_fresh_preflight_and_drain;
#[cfg(test)]
mod test_reconcile_lapsed;

pub use self::interface::{
    EmptySagaFamilyCallDepsParams, FreshSagaRunInput, MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE,
    MAX_SAGA_COMPENSABLE_STAGES, MAX_SAGA_STAGES, QueuedSingleUseInput, QueuedSingleUseInputMap,
    ReconcileLapsedSagaInput, RunSagaFn, SagaAtRestCustodyConfig, SagaClockConfig,
    SagaCompletionStatus, SagaCustodyConfig, SagaDrainDeadline, SagaExecutionMode,
    SagaExecutionModeKind, SagaExecutionPhase, SagaInternalFailureKind, SagaRunOutput,
    SagaRunnerFuture, SagaRunnerInternalError, SagaRunnerParams, SagaRunnerPayload,
    SagaRunnerReturn, StageInvocationMap, StageOutputMap,
};
pub use self::interface_deps::{SagaFamilyCallDeps, SagaRunnerDeps};
pub use self::interface_io::{StageCallInvocation, StageCallOutput};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EmptySagaFamilyCallDepsParamsOverrides, FreshSagaRunInputOverrides,
    QueuedSingleUseInputOverrides, ReconcileLapsedSagaInputOverrides,
    SagaAtRestCustodyConfigOverrides, SagaClockConfigOverrides, SagaCustodyConfigOverrides,
    SagaDrainDeadlineOverrides, SagaFamilyCallDepsOverrides, SagaRunOutputOverrides,
    SagaRunnerDepsOverrides, SagaRunnerInternalErrorOverrides, SagaRunnerParamsOverrides,
    SagaRunnerPayloadOverrides, build_empty_saga_family_call_deps_params,
    build_fresh_saga_run_input, build_queued_single_use_input, build_reconcile_lapsed_saga_input,
    build_saga_at_rest_custody_config, build_saga_clock_config, build_saga_custody_config,
    build_saga_drain_deadline, build_saga_family_call_deps, build_saga_run_output,
    build_saga_runner_deps, build_saga_runner_internal_error, build_saga_runner_params,
    build_saga_runner_payload, mock_run_saga,
};

/// Executes an admitted [`crate::fold::FoldedPlan`] flatly in topological order or reconciles a lapsed unsettled saga run (`XA-03@v2`, `XA-04@v4`, `SI-10`, `XA-10@v3`, `NF-R13`).
///
/// Dispatches all `46` upstream family ports without nesting composition, persists run-level `IdempotencyScopeKind::SagaRun` checkpoints
/// when compensable stages exist, performs reverse-topological compensation and forward finalization, recovers unconsumed move-only
/// `SingleUseWrapper` inputs across failed and unexecuted stages, and abandons on drain deadline without renewing leases.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, SI-10, XA-10@v3, BRANCH-RUN-FRESH-COMPLETED
/// // Contract: run_saga executes a zero-stage admitted FoldedPlan using clock-port wall-clock reads and resolves to SagaCompletionStatus::Finished.
/// // Arrange: a ClockPortSubstitute wired into SagaRunnerDeps, an empty FoldedPlan, and a FreshRun payload.
/// // Act: invoke run_saga and poll the returned SagaRunnerFuture to completion.
/// // Assert: returns Ok(SagaRunOutput) with completion_status Finished, zero stage outputs, and clock-issued timestamps.
/// # #[cfg(feature = "test-support")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use clock_port::call::{CallClockDeps, WiredClockMember};
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
///     build_clock_declaration,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
/// };
/// use plan_orchestrator::fold::{FoldedPlanOverrides, build_folded_plan};
/// use plan_orchestrator::saga_runner::{
///     SagaCompletionStatus, build_saga_runner_deps, build_saga_runner_params,
///     build_saga_runner_payload, run_saga,
/// };
///
/// // Arrange
/// let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
///     identifier: Some(ClockIdentifier::OsClock),
///     granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
///     accepted_request_forms: Some(BTreeSet::from([
///         ClockRequestForm::WallClockSample,
///         ClockRequestForm::MonotonicSample,
///     ])),
///     can_raise_post_admission_refusal_or_failure: Some(true),
/// });
/// let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
///     declaration: Some(clock_decl.clone()),
///     initial_wall_unix_millis: Some(1_700_000_100_000_u64),
///     ..Default::default()
/// });
/// let clock_deps = CallClockDeps {
///     members: BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         WiredClockMember {
///             declaration: clock_decl,
///             port: Box::new(clock_sub),
///         },
///     )]),
/// };
/// let deps = build_saga_runner_deps(&clock_deps, Default::default());
/// let plan = build_folded_plan(FoldedPlanOverrides {
///     topological_stage_order: Some(Vec::new()),
///     stages: Some(BTreeMap::new()),
///     ..Default::default()
/// });
/// let params = build_saga_runner_params(&plan, Default::default());
/// let payload = build_saga_runner_payload(Default::default());
///
/// // Act
/// let mut fut = run_saga(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let output = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("ready future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(output.completion_status, SagaCompletionStatus::Finished);
/// assert!(output.stage_outputs.is_empty());
/// assert_eq!(output.started_at_unix_millis, 1_700_000_100_000_u64);
/// # Ok(())
/// # }
/// # #[cfg(feature = "test-support")]
/// # run()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn run_saga<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    params: SagaRunnerParams<'a>,
    payload: SagaRunnerPayload<'a>,
) -> SagaRunnerFuture<'a> {
    match payload.mode {
        SagaExecutionMode::FreshRun(input) => {
            runner_fresh::execute_fresh_saga(deps, params, *input)
        }
        SagaExecutionMode::ReconcileLapsed(input) => {
            runner_reconcile::execute_reconcile_lapsed(deps, params, *input)
        }
    }
}
