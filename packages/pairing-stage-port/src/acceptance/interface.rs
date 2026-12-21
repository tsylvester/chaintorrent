//! Public acceptance signature, dependency, parameter, payload, and secret-free composition-refusal types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingInnerCollaborator, PairingInputSlot, PairingKemSuite,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingStageDeclaration,
    PairingStageInputForms, PairingStageOutputForms, PairingStagePlanParams,
    RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
};

/// Fieldless standalone dependency slot for `pairing-stage-port` form acceptance, holding zero collaborator handles per least authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageAcceptanceDeps;

/// Static member declaration, plan parameters, release compatibility policy, collaborator wiring, and deployment credential coverage inputs for `pairing-stage-port` form acceptance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageAcceptanceParams {
    /// Static member declaration whose accepted form sets, policy invariants, and finality floor govern admission.
    pub declaration: PairingStageDeclaration,
    /// Validated stage plan parameters fixing expected input and output slot forms ahead of execution.
    pub plan_params: PairingStagePlanParams,
    /// Release compatibility set policy (`DualStage` vs `PostQuantumOnly`).
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Wired inner collaborators checked against `declaration.declared_inner_collaborators()` (`IC-05`).
    pub wired_collaborators: BTreeSet<PairingInnerCollaborator>,
    /// Configured device authentication signature scheme (`SignatureSchemeId::MlDsa87`, `X33`).
    pub device_signer_scheme: SignatureSchemeId,
    /// Configured explicit replay-keying mode (`ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
    /// Configured session key-derivation function (`SuiteKdfIdentifier::Kmac256`, `X33`).
    pub session_kdf: SuiteKdfIdentifier,
    /// Deployment credential forms that synced reader `envelope_secrets` must cover (empty when unconstrained).
    pub required_credential_forms: BTreeSet<CredentialForm>,
}

/// Per-stage execution-scope, single-use consumption-mode, admission finality tier, and pre-decode input form-descriptor payload for `pairing-stage-port` form acceptance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageAcceptancePayload {
    /// Execution idempotency scope checked against `PairingEffectPosture::NonIrreversibleInProcess`.
    pub execution_scope: IdempotencyScopeKind,
    /// Single-use consumption commit mode confined to `SingleUseCommitMode::OutputEmission`.
    pub single_use_commit_mode: SingleUseCommitMode,
    /// Declared or receipt-observed settlement finality tier of the device-admission transaction.
    pub admission_settlement_tier: SettlementTierIdentifier,
    /// Declared upstream or receipt-observed pre-decode input slot form descriptors.
    pub input_forms: PairingStageInputForms,
}

/// Direct two-arm return alias for `pairing-stage-port` form acceptance with zero per-function return wrapper.
pub type PairingStageAcceptanceReturn =
    Result<PairingStageOutputForms, PairingStageCompositionRefusal>;

/// Standalone four-slot function-pointer signature for `pairing-stage-port` form acceptance.
pub type PairingStageAcceptanceFn = fn(
    &PairingStageAcceptanceDeps,
    PairingStageAcceptanceParams,
    PairingStageAcceptancePayload,
) -> PairingStageAcceptanceReturn;

pub(super) type InternalAcceptanceCheckReturn = Result<(), PairingStageCompositionRefusal>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IdentityAndReaderCommitmentSlots {
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) pq_anchor_form: PqKeyCommitmentFormDescriptor,
    pub(super) reader_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EncapsulateKemSlots {
    pub(super) reader_ephemeral_public_key_form: EnvelopePublicKeyFormDescriptor,
    pub(super) device_binding_pop_form: PopStatementFormDescriptor,
    pub(super) hedged_wrap_coins_form: WrapCoinsFormDescriptor,
}

/// Uniquely owned secret-free composition-refusal error for [`super`], carrying zero `Arc`/`Rc` handles and zero raw secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingStageCompositionRefusal {
    /// Wired collaborator set omitted a mandatory inner collaborator declared on `declaration` (`IC-05`).
    MissingWiredInnerCollaborator {
        /// Lowest-ordered missing [`PairingInnerCollaborator`].
        missing_collaborator: PairingInnerCollaborator,
    },
    /// Configured device authentication scheme is not post-quantum `ML-DSA-87` (`IW-05`, `X33`).
    NonMlDsa87DeviceSignerScheme {
        /// Mandatory signer scheme required by `declaration`.
        required_scheme: SignatureSchemeId,
        /// Actual configured signer scheme that was refused.
        actual_scheme: SignatureSchemeId,
    },
    /// Configured session KDF is not post-quantum `NIST SP 800-185` `KMAC256` (`IW-05`, `X33`).
    NonPostQuantumSessionKdf {
        /// Mandatory session KDF required by `declaration`.
        required_kdf: SuiteKdfIdentifier,
        /// Actual configured session KDF that was refused.
        actual_kdf: SuiteKdfIdentifier,
    },
    /// Configured replay-keying mode is not `ReplayKeyingModeIdentifier::IntentCounter` (`X33`).
    UnsupportedReplayKeyingMode {
        /// Mandatory replay-keying mode required by `declaration`.
        required_mode: ReplayKeyingModeIdentifier,
        /// Actual configured replay-keying mode that was refused.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Plan requested a `Q17g` pairwise KEM cipher suite absent from `declaration.accepted_kem_suites()`.
    KemSuiteNotAcceptedByDeclaration {
        /// Unaccepted [`PairingKemSuite`] requested by `plan_params`.
        requested_suite: PairingKemSuite,
    },
    /// Plan requested a reader-bootstrap commit-reveal form absent from `declaration.accepted_commit_reveal_forms()`.
    CommitRevealFormNotAcceptedByDeclaration {
        /// Unaccepted [`PairingCommitRevealFormDescriptor`] requested by `plan_params`.
        requested_form: PairingCommitRevealFormDescriptor,
    },
    /// Plan requested an `XA-02` SAS confirmation form absent from `declaration.accepted_sas_confirmation_forms()`.
    SasConfirmationFormNotAcceptedByDeclaration {
        /// Unaccepted [`PairingSasConfirmationFormDescriptor`] requested by `plan_params`.
        requested_form: PairingSasConfirmationFormDescriptor,
    },
    /// Plan requested a pairing session transform absent from `declaration.accepted_session_forms()`.
    SessionFormNotAcceptedByDeclaration {
        /// Unaccepted [`PairingSessionFormDescriptor`] requested by `plan_params`.
        requested_form: PairingSessionFormDescriptor,
    },
    /// Plan requested a chain-forms profile absent from `declaration.accepted_chain_forms()`.
    ChainFormsNotAcceptedByDeclaration {
        /// Unaccepted [`SuiteChainFormsIdentifier`] requested by `plan_params`.
        requested_chain_forms: SuiteChainFormsIdentifier,
    },
    /// Plan requested a post-quantum identity anchor form absent from `declaration.accepted_pq_anchor_forms()`.
    PqAnchorFormNotAcceptedByDeclaration {
        /// Unaccepted [`PqKeyCommitmentFormDescriptor`] requested by `plan_params`.
        requested_form: PqKeyCommitmentFormDescriptor,
    },
    /// Plan requested a synced recipient secret form absent from `declaration.accepted_recipient_secret_forms()`.
    RecipientSecretFormNotAcceptedByDeclaration {
        /// Lowest-ordered unaccepted [`RecipientDeliverySecretForm`] requested by `plan_params`.
        requested_form: RecipientDeliverySecretForm,
    },
    /// Release compatibility policy excludes the plan's selected chain-forms profile (`IC-05`, `IW-05`).
    ChainFormsExcludedByReleaseSet {
        /// Active [`ReleaseCompatibilitySetFormDescriptor`] policy.
        release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
        /// Excluded [`SuiteChainFormsIdentifier`] requested by `plan_params`.
        requested_chain_forms: SuiteChainFormsIdentifier,
    },
    /// Release compatibility policy excludes a synced recipient secret form's compatibility statement (`IC-05`, `IW-05`).
    RecipientSecretFormExcludedByReleaseSet {
        /// Active [`ReleaseCompatibilitySetFormDescriptor`] policy.
        release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
        /// Lowest-ordered excluded [`RecipientDeliverySecretForm`].
        secret_form: RecipientDeliverySecretForm,
        /// Projected [`CompatibilityStatementFormDescriptor`] rejected by `release_compatibility_form`.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Required deployment credential form is unadmitted by release/chain policy or uncovered by `synced_recipient_secret_forms` (`IC-05`, `IW-05`).
    UncoveredCredentialForm {
        /// Lowest-ordered uncovered [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// Plan minimum admission settlement tier lies strictly below `declaration.minimum_admission_tier()` (`IC-05`, `IW-05`).
    PlanAdmissionTierBelowDeclarationMinimum {
        /// Minimum confirmed settlement tier mandated by `declaration`.
        declaration_minimum: VerifiedAdmissionSettlementTier,
        /// Lower minimum confirmed settlement tier requested by `plan_params`.
        plan_minimum: VerifiedAdmissionSettlementTier,
    },
    /// Top-level `IdempotencyScopeKind::SagaRun` is forbidden on stage execution (`IC-05`, `IW-05`).
    SagaRunScopeForbiddenOnStageExecution,
    /// Irreversible-only compensation or finalizer scope is forbidden on a non-irreversible in-process pairing stage (`IC-05`, `IW-05`).
    CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage {
        /// Refused irreversible-only [`IdempotencyScopeKind`].
        actual_scope: IdempotencyScopeKind,
    },
    /// Single-use consumption commit mode other than `SingleUseCommitMode::OutputEmission` is forbidden (`IC-05`, `IW-05`).
    ForbiddenSingleUseCommitMode {
        /// Refused [`SingleUseCommitMode`].
        actual_mode: SingleUseCommitMode,
    },
    /// Unconfirmed `SettlementTierIdentifier::Included` admission transaction cannot authorize secret synchronization (`IC-05`, `IW-05`).
    UnverifiedIncludedAdmissionTierRefused,
    /// Observed confirmed admission settlement tier lies below the plan's minimum finality floor (`IC-05`, `IW-05`).
    AdmissionTierBelowPlanMinimum {
        /// Minimum confirmed settlement tier required by `plan_params`.
        required_minimum: VerifiedAdmissionSettlementTier,
        /// Observed [`SettlementTierIdentifier`] falling below `required_minimum`.
        actual_tier: SettlementTierIdentifier,
    },
    /// `payload.input_forms` selected a different [`PairingSessionFormDescriptor`] arm than `plan_params.expected_input_forms()`.
    InputFormsSessionArmMismatch {
        /// Expected session transform arm from `plan_params`.
        expected_session_form: PairingSessionFormDescriptor,
        /// Actual session transform arm carried by `payload.input_forms`.
        actual_session_form: PairingSessionFormDescriptor,
    },
    /// `ConfirmAndWrap` selected a different [`PairingCommitRevealFormDescriptor`] bootstrap arm than `plan_params.commit_reveal_form()`.
    WrapBootstrapArmMismatch {
        /// Expected commit-reveal bootstrap form from `plan_params`.
        expected_commit_reveal_form: PairingCommitRevealFormDescriptor,
        /// Actual commit-reveal bootstrap form carried by `RootWrapBootstrapInputForms`.
        actual_commit_reveal_form: PairingCommitRevealFormDescriptor,
    },
    /// Principal identity slot descriptor disagreed with the plan's chain-projected [`PrincipalIdFormDescriptor`].
    PrincipalSlotFormMismatch {
        /// Offending input slot (`PairingInputSlot::PrincipalIdentity`).
        slot: PairingInputSlot,
        /// Expected [`PrincipalIdFormDescriptor`].
        expected_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] presented on receipt or fold.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Post-quantum anchor slot descriptor disagreed with `plan_params.pq_anchor_form()`.
    PqAnchorSlotFormMismatch {
        /// Offending input slot (`PairingInputSlot::IdentityPqAnchor`).
        slot: PairingInputSlot,
        /// Expected [`PqKeyCommitmentFormDescriptor`].
        expected_form: PqKeyCommitmentFormDescriptor,
        /// Actual [`PqKeyCommitmentFormDescriptor`] presented on receipt or fold.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Reader or root device handshake commitment slot refused non-`PostQuantumOrHybridHandshake` descriptor (`X33`).
    DeviceCommitmentFormRefused {
        /// Offending input slot (`ReaderDeviceCommitment` or `RootDeviceCommitment`).
        slot: PairingInputSlot,
        /// Expected [`HandshakeKeyCommitmentFormDescriptor`].
        expected_form: HandshakeKeyCommitmentFormDescriptor,
        /// Actual [`HandshakeKeyCommitmentFormDescriptor`] presented on receipt or fold.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Reader ephemeral `ML-KEM` public-key slot disagreed with the plan's pairwise suite projection.
    EphemeralPublicKeySlotFormMismatch {
        /// Offending input slot (`PairingInputSlot::ReaderEphemeralPublicKey`).
        slot: PairingInputSlot,
        /// Expected pairwise [`EnvelopePublicKeyFormDescriptor`].
        expected_form: EnvelopePublicKeyFormDescriptor,
        /// Actual [`EnvelopePublicKeyFormDescriptor`] presented on receipt or fold.
        actual_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Device-binding PoP statement slot disagreed with the plan's pairwise suite projection.
    DeviceBindingPopSlotFormMismatch {
        /// Offending input slot (`PairingInputSlot::DeviceBindingPop`).
        slot: PairingInputSlot,
        /// Expected pairwise [`PopStatementFormDescriptor`].
        expected_form: PopStatementFormDescriptor,
        /// Actual [`PopStatementFormDescriptor`] presented on receipt or fold.
        actual_form: PopStatementFormDescriptor,
    },
    /// Hedged `ML-KEM` wrap-coins slot disagreed with the plan's pairwise suite projection (`X33`).
    HedgedWrapCoinsSlotFormMismatch {
        /// Offending input slot (`PairingInputSlot::HedgedWrapCoins`).
        slot: PairingInputSlot,
        /// Expected pairwise [`WrapCoinsFormDescriptor`].
        expected_form: WrapCoinsFormDescriptor,
        /// Actual [`WrapCoinsFormDescriptor`] presented on receipt or fold.
        actual_form: WrapCoinsFormDescriptor,
    },
    /// Reader ephemeral `dk_pair` decapsulation-key slot disagreed with the plan's `MemoryOnly` pairwise suite projection (`IW-05`).
    EphemeralDecapsulationKeySlotFormMismatch {
        /// Offending input slot (`PairingInputSlot::EphemeralDecapsulationKey`).
        slot: PairingInputSlot,
        /// Expected `MemoryOnly` pairwise [`EnvelopeSecretKeyFormDescriptor`].
        expected_form: EnvelopeSecretKeyFormDescriptor,
        /// Actual [`EnvelopeSecretKeyFormDescriptor`] presented on receipt or fold.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// Pairwise secret-sync envelope slot disagreed with the plan's pairwise suite projection.
    PairwiseEnvelopeSlotFormMismatch {
        /// Offending input slot (`PairingInputSlot::PairwiseSyncEnvelope`).
        slot: PairingInputSlot,
        /// Expected pairwise [`EnvelopeProductFormDescriptor`].
        expected_form: EnvelopeProductFormDescriptor,
        /// Actual [`EnvelopeProductFormDescriptor`] presented on receipt or fold.
        actual_form: EnvelopeProductFormDescriptor,
    },
    /// Root `holder_seed` export across `pairing-stage-port` is strictly forbidden (`IW-05`).
    HolderSeedExportForbidden {
        /// Offending [`PairingInputSlot`] carrying `SecretMaterialKind::HolderSeed`.
        slot: PairingInputSlot,
        /// Actual `HolderSeed` [`SecretFormDescriptor`] presented on `slot`.
        actual_form: SecretFormDescriptor,
    },
    /// Secret slot descriptor disagreed with its expected `MemoryOnly` [`SecretFormDescriptor`].
    SecretSlotFormRefused {
        /// Offending [`PairingInputSlot`] (`RootStaticHedgeSalt`).
        slot: PairingInputSlot,
        /// Expected [`SecretFormDescriptor`].
        expected_form: SecretFormDescriptor,
        /// Actual [`SecretFormDescriptor`] presented on `slot`.
        actual_form: SecretFormDescriptor,
    },
    /// Single-use slot descriptor disagreed with its expected [`SingleUseFormDescriptor`] (`IC-05`, `IW-05`, `XA-02`).
    SingleUseSlotFormRefused {
        /// Offending [`PairingInputSlot`] (`PreEstablishedSessionKey`, `CommitRevealToken`, `EphemeralDecapsulationKey`, or `LocalPresenceNonce`).
        slot: PairingInputSlot,
        /// Expected [`SingleUseFormDescriptor`].
        expected_form: SingleUseFormDescriptor,
        /// Actual [`SingleUseFormDescriptor`] presented on `slot`.
        actual_form: SingleUseFormDescriptor,
    },
    /// `MemoryOnly` pairwise `dk_pair` key form is forbidden inside synced recipient `envelope_secrets` bundles (`IW-05`).
    PairwiseKeyForbiddenInRecipientSecretsBundle {
        /// Lowest-ordered offending pairwise [`EnvelopeSecretKeyFormDescriptor`].
        offending_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// Synced recipient `envelope_secrets` bundle disagreed with the plan's projected `CustodyProtected` secret-key forms (`IC-05`, `IW-05`).
    RecipientSecretsBundleMismatch {
        /// Expected `CustodyProtected` [`EnvelopeSecretKeyFormDescriptor`] set projected from `plan_params`.
        expected_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
        /// Actual `CustodyProtected` [`EnvelopeSecretKeyFormDescriptor`] set presented on `RecipientSecretsBundle`.
        actual_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
    },
}
