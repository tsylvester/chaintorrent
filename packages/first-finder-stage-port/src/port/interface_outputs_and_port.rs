//! Typed boundary output objects, [`FirstFinderStageOutput`], direct port return aliases, and dynamically dispatchable [`IFirstFinderStagePort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, OutputSlotCustodyMode, SettlementOutcomeEnvelope,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{DeploymentId, IntervalIndex};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::merkle_commitment::MerkleRootProduct;
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorProduct};

use crate::declaration::{
    FirstFinderCheckpointKind, FirstFinderEscrowHandoverState, FirstFinderEscrowRaceDisposition,
    OpaqueContentMediaType,
};
use crate::error::FirstFinderStageError;

use super::interface_error::FirstFinderStagePortValidationError;
use super::interface_identifiers::FirstFinderStagePortParams;
use super::interface_inputs::FirstFinderStagePortPayload;

/// Boundary constructor parameters for [`ForegroundCasServedOutput::try_new`] (`FF-01`, `FF-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForegroundCasServedOutputConstructorParams {
    /// Non-empty, non-whitespace-only opaque upstream package alias key (`1..=MAX_UPSTREAM_PACKAGE_KEY_BYTES`).
    pub upstream_package_key: String,
    /// Universal `CT-MERKLE-512-4K-V1` plaintext asset root (`MerkleRootForm::PlaintextPublic`).
    pub plaintext_root: MerkleRootProduct,
    /// Explicit upstream release-attestation presence classification.
    pub upstream_attestation_presence: UpstreamAttestationPresence,
    /// Verified logical `u64` Content Object byte length committed into local CAS (`0`-byte objects valid; zero arbitrary core cap).
    pub committed_content_object_bytes: u64,
    /// Optional bounded opaque RFC 6838 `media_type` descriptor carried strictly as pass-through metadata and never branched on.
    pub media_type: Option<OpaqueContentMediaType>,
    /// Must be `true` per `FF-02`, certifying foreground serving preceded background bootstrap completion.
    pub served_before_background_bootstrap: bool,
}

/// Two-arm boundary constructor return alias for [`ForegroundCasServedOutput::try_new`].
pub type ForegroundCasServedOutputReturn =
    Result<ForegroundCasServedOutput, FirstFinderStagePortValidationError>;

/// Validated synchronous foreground CAS serve output (`FF-01`, `FF-02`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, BRANCH-OUTPUT-FOREGROUND-CAS-VALID
/// // Contract: ForegroundCasServedOutput::try_new admits verified PlaintextPublic CAS commits served ahead of background bootstrap and projects ForegroundCasServed output form.
/// // Arrange: ForegroundCasServedOutputConstructorParams with package key "@scope/pkg@1.0.0", PlaintextPublic root, RecordedAbsence, 4096 bytes, and served_before_background_bootstrap = true.
/// // Act: construct ForegroundCasServedOutput via try_new and query output_form().
/// // Assert: construction succeeds and output_form matches FirstFinderStageOutputForm::ForegroundCasServed.
/// use first_finder_stage_port::declaration::FirstFinderStageOutputForm;
/// use first_finder_stage_port::port::{
///     FirstFinderStageOutput, FirstFinderStageOutputKind, ForegroundCasServedOutput,
///     ForegroundCasServedOutputConstructorParams,
/// };
/// use protocol_products::compatibility_suite::UpstreamAttestationPresence;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
///     MerkleRootProductConstructorParams, MerkleRootView,
/// };
///
/// // Arrange
/// let root_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x2A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let plaintext_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: root_form,
///     view: MerkleRootView::PlaintextPublic { root },
/// })?;
///
/// // Act
/// let served = ForegroundCasServedOutput::try_new(ForegroundCasServedOutputConstructorParams {
///     upstream_package_key: "@scope/pkg@1.0.0".to_owned(),
///     plaintext_root,
///     upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
///     committed_content_object_bytes: 4_096,
///     media_type: None,
///     served_before_background_bootstrap: true,
/// })?;
/// let wrapped = FirstFinderStageOutput::ForegroundCasServed(Box::new(served));
///
/// // Assert
/// assert_eq!(wrapped.kind(), FirstFinderStageOutputKind::ForegroundCasServed);
/// assert_eq!(
///     wrapped.output_form(),
///     FirstFinderStageOutputForm::ForegroundCasServed {
///         plaintext_root_form: root_form,
///         upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForegroundCasServedOutput {
    pub(super) upstream_package_key: String,
    pub(super) plaintext_root: MerkleRootProduct,
    pub(super) upstream_attestation_presence: UpstreamAttestationPresence,
    pub(super) committed_content_object_bytes: u64,
    pub(super) media_type: Option<OpaqueContentMediaType>,
    pub(super) served_before_background_bootstrap: bool,
}

/// Boundary constructor parameters for [`BootstrapCompletedOutput::try_new`] (`FF-04` to `FF-08`, `CR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapCompletedOutputConstructorParams {
    /// Committed canonical `FF-04` registry-assigned `deployment_id`.
    pub deployment_id: DeploymentId,
    /// Single-use commit receipt proving `deployment_id` consumed under `DurableStoreCustody` or `OutputEmission`.
    pub deployment_id_commit_receipt: SingleUseCommitReceipt,
    /// Public First Finder escrow hash card (`FirstFinderEscrowPublic`).
    pub hash_card: DeploymentHashCardProduct,
    /// Deployment ciphertext Merkle root (`MerkleObjectRole::Ciphertext`).
    pub ciphertext_root: MerkleRootProduct,
    /// Deployment sidecar Merkle root (`MerkleObjectRole::Sidecar`) sharing `ciphertext_root`'s scheme.
    pub sidecar_root: MerkleRootProduct,
    /// Non-empty uniform `DeploymentCiphertext` swarm locators (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`).
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Non-empty uniform `DeploymentSidecar` swarm locators (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`).
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Self-grant credential envelope delivered to the First Finder.
    pub self_grant_envelope: EnvelopeProduct,
    /// Self-grant genesis interval (`IntervalIndexFormDescriptor::GenesisZero`).
    pub self_grant_interval: IntervalIndex,
    /// Runtime escrow race disposition (`CanonicalWinner` or `RaceLoserZeroizedAndResolved`).
    pub race_disposition: FirstFinderEscrowRaceDisposition,
    /// Runtime escrow issuance-secret handover state (`RetainedAwaitingClaim` or `HandoverAcknowledgedErased`).
    pub handover_state: FirstFinderEscrowHandoverState,
    /// Whether persistent seeding of ciphertext and sidecar is active (`true` required on `CanonicalWinner`).
    pub persistent_seeding_active: bool,
    /// Whether the First Finder self-grant mint settled (`true` required on `CanonicalWinner`).
    pub self_grant_settled: bool,
    /// Whether race-loser private material was zeroized (must equal `race_disposition.requires_loser_material_zeroization()`).
    pub loser_material_zeroized: bool,
}

/// Two-arm boundary constructor return alias for [`BootstrapCompletedOutput::try_new`].
pub type BootstrapCompletedOutputReturn =
    Result<BootstrapCompletedOutput, FirstFinderStagePortValidationError>;

/// Validated completed asynchronous First Finder escrow bootstrap output (`FF-04` to `FF-08`, `CR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapCompletedOutput {
    pub(super) deployment_id: DeploymentId,
    pub(super) deployment_id_commit_receipt: SingleUseCommitReceipt,
    pub(super) hash_card: DeploymentHashCardProduct,
    pub(super) ciphertext_root: MerkleRootProduct,
    pub(super) sidecar_root: MerkleRootProduct,
    pub(super) ciphertext_locators: Vec<SwarmLocatorProduct>,
    pub(super) sidecar_locators: Vec<SwarmLocatorProduct>,
    pub(super) ciphertext_locator_form: SwarmLocatorForm,
    pub(super) sidecar_locator_form: SwarmLocatorForm,
    pub(super) self_grant_envelope: EnvelopeProduct,
    pub(super) self_grant_interval: IntervalIndex,
    pub(super) race_disposition: FirstFinderEscrowRaceDisposition,
    pub(super) handover_state: FirstFinderEscrowHandoverState,
    pub(super) persistent_seeding_active: bool,
    pub(super) self_grant_settled: bool,
    pub(super) loser_material_zeroized: bool,
}

/// Validated constructor parameters for infallible [`BootstrapCheckpointRecordedOutput::from_validated`] (`FF-03`, `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderValidatedCheckpointRecordedOutputParams {
    /// Narrowed non-`SagaRun` execution idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Runtime durable checkpoint kind reached.
    pub checkpoint_kind: FirstFinderCheckpointKind,
    /// Data-only lease-fenced settlement outcome envelope whose `fencing_token` is authoritative.
    pub settlement_envelope: SettlementOutcomeEnvelope,
    /// Durable output-slot custody mode.
    pub output_slot_custody_mode: OutputSlotCustodyMode,
}

/// Boundary constructor parameters for [`BootstrapCheckpointRecordedOutput::try_new`] (`FF-03`, `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapCheckpointRecordedOutputConstructorParams {
    /// Narrowed non-`SagaRun` execution idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Expected authoritative lease [`FencingToken`] that must equal `settlement_envelope.fencing_token()`.
    pub fencing_token: FencingToken,
    /// Runtime durable checkpoint kind reached.
    pub checkpoint_kind: FirstFinderCheckpointKind,
    /// Data-only lease-fenced settlement outcome envelope.
    pub settlement_envelope: SettlementOutcomeEnvelope,
    /// Durable output-slot custody mode.
    pub output_slot_custody_mode: OutputSlotCustodyMode,
}

/// Two-arm boundary constructor return alias for [`BootstrapCheckpointRecordedOutput::try_new`].
pub type BootstrapCheckpointRecordedOutputReturn =
    Result<BootstrapCheckpointRecordedOutput, FirstFinderStagePortValidationError>;

/// Validated lease-fenced durable bootstrap checkpoint output (`FF-03`, `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapCheckpointRecordedOutput {
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) checkpoint_kind: FirstFinderCheckpointKind,
    pub(super) settlement_envelope: SettlementOutcomeEnvelope,
    pub(super) output_slot_custody_mode: OutputSlotCustodyMode,
}

/// Closed boundary output sum returned directly inside [`FirstFinderStagePortReturn`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageOutput {
    /// Synchronous foreground CAS serve output (`FF-01`, `FF-02`).
    ForegroundCasServed(Box<ForegroundCasServedOutput>),
    /// Completed asynchronous escrow bootstrap, persistent seeding, and self-grant output (`FF-04` to `FF-08`).
    BootstrapCompleted(Box<BootstrapCompletedOutput>),
    /// Lease-fenced durable bootstrap checkpoint output (`FF-03`, `FF-07`).
    BootstrapCheckpointRecorded(Box<BootstrapCheckpointRecordedOutput>),
}

/// Direct two-arm family return alias for [`IFirstFinderStagePort::invoke`] with zero per-function return wrapper.
pub type FirstFinderStagePortReturn = Result<FirstFinderStageOutput, FirstFinderStageError>;

/// Heap-allocated, sendable future returned by [`IFirstFinderStagePort::invoke`].
pub type FirstFinderStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = FirstFinderStagePortReturn> + Send + 'a>>;

/// Dynamically dispatchable `Send`-future port trait for the `first-finder-stage-port` family (`FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-PORT-DYN-OBJECT-SAFETY
/// // Contract: IFirstFinderStagePort is dyn-compatible across &dyn and Box<dyn> and its invoke future is Send + resolves directly to Result<FirstFinderStageOutput, FirstFinderStageError>.
/// // Arrange: a Send + Sync unit implementer boxed as Box<dyn IFirstFinderStagePort> returning an Err(FirstFinderStageError).
/// // Act: invoke through &dyn IFirstFinderStagePort and poll the returned Send future once.
/// // Assert: the dyn future is Send and resolves directly to the expected FirstFinderStageError.
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams,
/// };
/// use first_finder_stage_port::declaration::{
///     ContentByteLimitPolicy, FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase,
///     FirstFinderStageIdentifier, FirstFinderStagePlanParameters,
///     FirstFinderStagePlanParametersConstructorParams, MAX_FIRST_FINDER_FRAME_BYTES,
///     MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
/// };
/// use first_finder_stage_port::error::{
///     FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageError,
///     FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
///     FirstFinderValueRefusalDetail,
/// };
/// use first_finder_stage_port::port::{
///     FirstFinderStageCallFuture, FirstFinderStageInvocationEnvelope,
///     FirstFinderStagePortParams, FirstFinderStagePortPayload, FirstFinderStagePortPayloadParams,
///     FirstFinderStageResumeByKeyInput, FirstFinderStageResumeByKeyInputParams,
///     FirstFinderValidatedPhaseAction, FirstFinderValidatedPortParams, IFirstFinderStagePort,
/// };
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::piece_geometry::CounterLayout;
///
/// struct DemoPort;
/// impl IFirstFinderStagePort for DemoPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: FirstFinderStagePortParams,
///         _payload: FirstFinderStagePortPayload,
///     ) -> FirstFinderStageCallFuture<'a> {
///         Box::pin(async {
///             Err(FirstFinderStageError::from_validated(
///                 FirstFinderValidatedErrorParams {
///                     phase: FirstFinderBootstrapPhase::ForegroundCasServe,
///                     failed_capability: FirstFinderFailedCapability::StageAdmission,
///                     recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
///                     payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
///                         detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
///                             identifier: FirstFinderStageIdentifier::Bootstrap,
///                         },
///                         unconsumed_inputs: None,
///                     },
///                 },
///             ))
///         })
///     }
/// }
///
/// fn assert_send<T: Send>(_: &T) {}
///
/// // Arrange
/// let boxed: Box<dyn IFirstFinderStagePort> = Box::new(DemoPort);
/// let port_ref: &dyn IFirstFinderStagePort = boxed.as_ref();
/// let plan_parameters = FirstFinderStagePlanParameters::try_new(
///     FirstFinderStagePlanParametersConstructorParams {
///         origin: FirstFinderBootstrapOrigin::DirectOnMiss,
///         compatibility_statement_form:
///             CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         min_settlement_tier: SettlementTierIdentifier::Hard,
///         require_self_grant_on_completion: true,
///         require_persistent_seeding_on_completion: true,
///         content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///         max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///         max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
///     },
/// )?;
/// let params = FirstFinderStagePortParams::from_validated(FirstFinderValidatedPortParams {
///     plan_parameters,
///     phase_action: FirstFinderValidatedPhaseAction::Execute {
///         target_phase: FirstFinderBootstrapPhase::ForegroundCasServe,
///     },
/// });
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; 32],
///         stage_identity_digest: [0x22_u8; 64],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let payload = FirstFinderStagePortPayload::from_validated(FirstFinderStagePortPayloadParams {
///     idempotency_key,
///     envelope: FirstFinderStageInvocationEnvelope::ResumeByKey(
///         FirstFinderStageResumeByKeyInput::from_validated(
///             FirstFinderStageResumeByKeyInputParams {
///                 fencing_token: None,
///                 expected_input_fingerprint: None,
///                 last_observed_checkpoint: None,
///             },
///         ),
///     ),
/// });
///
/// // Act
/// let mut fut = port_ref.invoke(params, payload);
/// assert_send(&fut);
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let outcome = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert!(matches!(outcome, Poll::Ready(Err(_))));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IFirstFinderStagePort: Send + Sync {
    /// Executes, finalizes, or compensates a First Finder bootstrap phase directly returning [`FirstFinderStagePortReturn`] inside a `Send` future.
    fn invoke<'a>(
        &'a self,
        params: FirstFinderStagePortParams,
        payload: FirstFinderStagePortPayload,
    ) -> FirstFinderStageCallFuture<'a>;
}
