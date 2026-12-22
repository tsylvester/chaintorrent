//! Secret-free public multi-use output receipt records, [`InstallStageOutput`], named signature aliases, and the dynamically dispatchable [`IInstallStagePort`] trait for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, SettlementOutcomeEnvelope,
    SettlementOutcomeRecordVersion,
};
use protocol_products::compatibility_suite::CompatibilityStatementProduct;
use protocol_products::key_commitment::{DidDocumentAnchor, PqKeyCommitment};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    ConfigurableEndpointRole, HealthReportFormDescriptor, InstallCheckpointKind,
    InstallCompositionFormDescriptor, InstallControlSurface, InstallOperatingMode,
    InstallOperationKind, InstallStageCrashRepetitionBehavior, InstallStageFinalityMode,
    InstallStageIdentifier, InstallStageInnerFamilyKind, InstallStoreRootKind,
    OnboardingEntrySurface, PlatformTargetFormDescriptor, RedirectFormDescriptor,
    ServiceLifecycleAction, StoreRootLayoutFormDescriptor, SwarmClientProvisioningMode,
    UninstallPreservationPolicy, UpdateSchemaTransitionKind,
};
use crate::error::InstallStageError;

use super::interface_inputs::{InstallStagePortParams, InstallStagePortPayload};

/// Secret-free public multi-use installation receipt emitted across every install-stage operation (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReceiptOutput {
    /// Closed `install-stage-port` member identifier executing the stage.
    pub member_id: InstallStageIdentifier,
    /// Executed installation lifecycle operation.
    pub operation: InstallOperationKind,
    /// Onboarding entry surface (`VsCodeExtension` or `postinstall`-free `NpmBootstrap`).
    pub entry_surface: OnboardingEntrySurface,
    /// Control surface driving the operation.
    pub control_surface: InstallControlSurface,
    /// Active installation operating mode (`FullNetworked` or `CacheOnly`).
    pub operating_mode: InstallOperatingMode,
    /// Validated host platform descriptor.
    pub platform: PlatformTargetFormDescriptor,
    /// Whether existing user state was preserved by this operation.
    pub preserves_existing_user_state: bool,
    /// Active configuration registry schema version (`>= MIN_CONFIG_SCHEMA_VERSION`).
    pub config_schema_version: u32,
    /// Optional configuration schema transition applied during signed atomic update.
    pub update_schema_transition: Option<UpdateSchemaTransitionKind>,
    /// Optional user-state preservation policy applied during uninstall.
    pub uninstall_policy: Option<UninstallPreservationPolicy>,
    /// Chronological host daemon service lifecycle actions executed (bounded by [`super::MAX_SERVICE_ACTIONS_PER_RUN`]).
    pub service_actions_applied: Vec<ServiceLifecycleAction>,
    /// Optional authenticated artifact Merkle root installed or updated.
    pub authenticated_artifact_root: Option<MerkleRoot>,
    /// Public post-quantum identity anchor commitment (`Some` in `FullNetworked`, `None` in `CacheOnly`).
    pub identity_anchor_commitment: Option<PqKeyCommitment>,
    /// Public DID document anchor (`Some` in `FullNetworked`, `None` in `CacheOnly`).
    pub did_document_anchor: Option<DidDocumentAnchor>,
}

/// Secret-free six-store-root provisioning and migration receipt (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreMigrationReceiptOutput {
    /// Validated six-store-root and IPC endpoint permission layout descriptor.
    pub layout: StoreRootLayoutFormDescriptor,
    /// Whether the local daemon IPC endpoint remains isolated from all six store roots.
    pub ipc_isolated_from_store_roots: bool,
    /// Operation that provisioned or migrated the store roots.
    pub operation: InstallOperationKind,
    /// Store roots provisioned or migrated during the invocation.
    pub provisioned_or_migrated_roots: BTreeSet<InstallStoreRootKind>,
    /// Whether existing populated user data remained preserved intact.
    pub existing_user_data_preserved: bool,
}

/// Secret-free pre-change redirect backup and restoration receipt (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectBackupReceiptOutput {
    /// `Some(AcceptedWithBackup { .. })` on accepted redirect activation or `None` on uninstall restoration.
    pub redirect_form: Option<RedirectFormDescriptor>,
    /// Whether a pre-change backup snapshot was required before mutation.
    pub backup_snapshot_required: bool,
    /// Authenticated Merkle root of the pre-change backup snapshot.
    pub backup_snapshot_root: MerkleRoot,
    /// Whether prior package-manager configuration was restored from backup.
    pub restored_prior_configuration: bool,
}

/// Secret-free admitted multi-family adapter composition receipt (`SI-09`, `SI-10`, `SI-12`, `IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositionStatementReceiptOutput {
    /// Validated cross-family composition form descriptor.
    pub form: InstallCompositionFormDescriptor,
    /// Admitted cryptographic compatibility statement product.
    pub admitted_statement: CompatibilityStatementProduct,
    /// Configured replaceable default endpoint roles.
    pub configured_endpoints: BTreeSet<ConfigurableEndpointRole>,
    /// Swarm client provisioning mode (`OwnedDefault` or `OptionalThirdPartyDelegated`).
    pub swarm_provisioning: SwarmClientProvisioningMode,
}

/// Secret-free active end-to-end health readiness report uniform across all control surfaces (`SI-13`, `IC-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HealthReportOutput {
    /// Health report form descriptor binding readiness to `ActiveEndToEndProbe`.
    pub form: HealthReportFormDescriptor,
    /// Probe completion timestamp in Unix milliseconds.
    pub probed_at_unix_millis: u64,
    /// Elapsed active probe duration in milliseconds.
    pub probe_elapsed_millis: u64,
    /// Inner families actively probed end to end.
    pub probed_families: BTreeSet<InstallStageInnerFamilyKind>,
}

/// Secret-free durable recovery checkpoint ledger and settlement outcome receipt (`SI-08`, `SI-15`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointLedgerReceiptOutput {
    /// Operation whose checkpoints were recorded.
    pub operation: InstallOperationKind,
    /// Stage finality mode (`Compensable` or `Resumable`).
    pub finality_mode: InstallStageFinalityMode,
    /// Crash-repetition recovery classification.
    pub crash_repetition: InstallStageCrashRepetitionBehavior,
    /// Additive settlement outcome record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Non-`SagaRun` execution idempotency scope.
    pub idempotency_scope: ExecutionIdempotencyScopeKind,
    /// Chronological non-repeating sequence of committed checkpoints (bounded by [`super::MAX_COMPLETED_CHECKPOINTS_PER_RUN`]).
    pub completed_checkpoints: Vec<InstallCheckpointKind>,
    /// Authoritative fencing token that committed the checkpoint ledger.
    pub authoritative_fencing_token: FencingToken,
    /// Additive-versioned, strictly data-only settlement outcome envelope.
    pub settlement_outcome_envelope: SettlementOutcomeEnvelope,
}

/// Secret-free public multi-use output bundle emitted by [`IInstallStagePort::invoke`] (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: SI-13, SI-18, IC-08, BRANCH-OUTPUT-PRESENT-SLOTS, BRANCH-OUTPUT-ADMITS-PROTECTED-READY, BRANCH-OUTPUT-REFUSES-PROTECTED-NON-READY-OR-ABSENT
/// // Contract: InstallStageOutput::present_slots reports mandatory and populated slots, and admits_protected_operations returns true solely when health_report is Ready.
/// // Arrange: an InstallStageOutput with Ready active-probe health_report and a copy with health_report set to None.
/// // Act: inspect present_slots() and admits_protected_operations() on both outputs.
/// // Assert: Ready output includes HealthReport and admits protected operations, whereas None omits HealthReport and refuses protected operations.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, FencingToken, OutputSlotCustodyMode, SettledOutputSlot,
///     SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
///     SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
///     SettlementOutcomeRecordVersion,
/// };
/// use install_stage_port::declaration::{
///     ArtifactSignatureScheme, HealthProbeBasis, HealthReportFormDescriptor,
///     InstallCheckpointKind, InstallControlSurface, InstallHealthState, InstallOperatingMode,
///     InstallOperationKind, InstallStageCrashRepetitionBehavior, InstallStageFinalityMode,
///     InstallStageIdentifier, InstallStageOutputSlot, MIN_CONFIG_SCHEMA_VERSION,
///     OnboardingEntrySurface, PlatformTargetFormDescriptor,
///     PlatformTargetFormDescriptorConstructorParams, ServiceFacilityKind, TargetCpuArchitecture,
///     TargetOperatingSystem,
/// };
/// use install_stage_port::port::{
///     CheckpointLedgerReceiptOutput, HealthReportOutput, InstallReceiptOutput, InstallStageOutput,
/// };
///
/// // Arrange
/// let platform = PlatformTargetFormDescriptor::try_new(PlatformTargetFormDescriptorConstructorParams {
///     operating_system: TargetOperatingSystem::Linux,
///     architecture: TargetCpuArchitecture::X86_64,
///     service_facility: ServiceFacilityKind::SystemdUser,
///     artifact_verifier: ArtifactSignatureScheme::Sigstore,
/// })?;
/// let token = FencingToken::initial();
/// let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
///     slot_index: 0,
///     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///     encoded_bytes: vec![0x01_u8],
/// })?;
/// let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
///     record_version: SettlementOutcomeRecordVersion::V1,
///     fencing_token: token,
///     settled_at_unix_millis: 1_740_000_000_100_u64,
///     payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
/// })?;
/// let ready_output = InstallStageOutput {
///     install_receipt: InstallReceiptOutput {
///         member_id: InstallStageIdentifier::Coordinator,
///         operation: InstallOperationKind::CleanInstall,
///         entry_surface: OnboardingEntrySurface::VsCodeExtension,
///         control_surface: InstallControlSurface::Cli,
///         operating_mode: InstallOperatingMode::FullNetworked,
///         platform,
///         preserves_existing_user_state: false,
///         config_schema_version: MIN_CONFIG_SCHEMA_VERSION,
///         update_schema_transition: None,
///         uninstall_policy: None,
///         service_actions_applied: Vec::new(),
///         authenticated_artifact_root: None,
///         identity_anchor_commitment: None,
///         did_document_anchor: None,
///     },
///     store_migration_receipt: None,
///     redirect_backup_receipt: None,
///     composition_statement_receipt: None,
///     health_report: Some(HealthReportOutput {
///         form: HealthReportFormDescriptor {
///             health_state: InstallHealthState::Ready,
///             probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
///             control_surface: InstallControlSurface::Cli,
///         },
///         probed_at_unix_millis: 1_740_000_000_500_u64,
///         probe_elapsed_millis: 50_u64,
///         probed_families: BTreeSet::new(),
///     }),
///     checkpoint_ledger_receipt: CheckpointLedgerReceiptOutput {
///         operation: InstallOperationKind::CleanInstall,
///         finality_mode: InstallStageFinalityMode::Compensable,
///         crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         completed_checkpoints: vec![InstallCheckpointKind::HealthVerified],
///         authoritative_fencing_token: token,
///         settlement_outcome_envelope: envelope,
///     },
/// };
/// let uninstall_output = InstallStageOutput {
///     health_report: None,
///     ..ready_output.clone()
/// };
///
/// // Act
/// let ready_slots = ready_output.present_slots();
/// let ready_admits = ready_output.admits_protected_operations();
/// let uninstall_slots = uninstall_output.present_slots();
/// let uninstall_admits = uninstall_output.admits_protected_operations();
///
/// // Assert
/// assert!(ready_slots.contains(&InstallStageOutputSlot::HealthReport));
/// assert!(ready_admits);
/// assert!(!uninstall_slots.contains(&InstallStageOutputSlot::HealthReport));
/// assert!(!uninstall_admits);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallStageOutput {
    /// Mandatory installation receipt emitted on every operation.
    pub install_receipt: InstallReceiptOutput,
    /// Optional six-store-root provisioning or migration receipt.
    pub store_migration_receipt: Option<StoreMigrationReceiptOutput>,
    /// Optional reversible redirect backup or restoration receipt.
    pub redirect_backup_receipt: Option<RedirectBackupReceiptOutput>,
    /// Optional admitted multi-family composition statement receipt.
    pub composition_statement_receipt: Option<CompositionStatementReceiptOutput>,
    /// Optional active end-to-end health readiness report.
    pub health_report: Option<HealthReportOutput>,
    /// Mandatory durable checkpoint ledger receipt emitted on every operation.
    pub checkpoint_ledger_receipt: CheckpointLedgerReceiptOutput,
}

/// Direct two-arm port invocation result returned inside [`InstallStageCallFuture`].
pub type InstallStagePortResult = Result<InstallStageOutput, InstallStageError>;

/// Heap-allocated `Send` future returned by [`IInstallStagePort::invoke`].
pub type InstallStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = InstallStagePortResult> + Send + 'a>>;

/// Cohesive, dynamically dispatchable `Send + Sync` capability port executing clean install, idempotent reinstall, interrupted-install resume, six-store-root migration, repair, signed atomic update, reversible redirect, and state-preserving uninstall (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: SI-01, SI-02, SI-13, SI-18, IC-01, IC-05, IC-08
/// // Contract: IInstallStagePort is dynamically dispatchable as `&dyn IInstallStagePort` with fixed three-argument `(&self, params, payload)` signature returning `InstallStageCallFuture`.
/// // Arrange: a zero-state struct implementing IInstallStagePort.
/// // Act: coerce a reference to `&dyn IInstallStagePort`.
/// // Assert: the trait object coercion compiles cleanly and enforces Send + Sync.
/// use install_stage_port::error::{InstallStageContextParams, InstallStageError};
/// use install_stage_port::port::{
///     IInstallStagePort, InstallStageCallFuture, InstallStagePortParams, InstallStagePortPayload,
/// };
///
/// struct ExamplePort;
/// impl IInstallStagePort for ExamplePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: InstallStagePortParams,
///         _payload: InstallStagePortPayload,
///     ) -> InstallStageCallFuture<'a> {
///         Box::pin(async move {
///             Err(InstallStageError::live_lease_conflict_in_flight(
///                 InstallStageContextParams {
///                     operation: None,
///                     checkpoint: None,
///                 },
///             ))
///         })
///     }
/// }
///
/// fn assert_dyn_port(_port: &dyn IInstallStagePort) {}
///
/// // Arrange
/// let port = ExamplePort;
///
/// // Act & Assert
/// assert_dyn_port(&port);
/// ```
pub trait IInstallStagePort: Send + Sync {
    /// Executes one lease-fenced install-stage operation and returns its secret-free multi-use receipt output or concrete-independent [`InstallStageError`].
    fn invoke<'a>(
        &'a self,
        params: InstallStagePortParams,
        payload: InstallStagePortPayload,
    ) -> InstallStageCallFuture<'a>;
}
