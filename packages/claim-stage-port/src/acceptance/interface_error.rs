//! Uniquely owned, secret-free, concrete-independent composition-refusal error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IssuanceSecretFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
    ClaimStageInnerCapability, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
    ParameterSetLifecycleAction, SidecarMutationPolicy,
};

/// Uniquely owned, secret-free, thread-safe pre-run fold and pre-decode receipt composition refusal for `claim-stage-port` (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStageCompositionRefusal {
    /// Stage plan parameters selected a [`ClaimStageOperation`] disagreeing with the member declaration.
    OperationMismatch {
        /// Operation declared on the selected member.
        declaration_operation: ClaimStageOperation,
        /// Operation selected by stage plan parameters.
        plan_operation: ClaimStageOperation,
    },
    /// Stage plan finality mode is not admitted by the member declaration.
    FinalityModeNotAdmitted {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Unadmitted finality mode requested by the plan.
        finality_mode: ClaimStageFinalityMode,
    },
    /// Stage plan crash-repetition policy is not admitted by the member declaration.
    CrashRepetitionPolicyNotAdmitted {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Unadmitted crash-repetition policy requested by the plan.
        crash_repetition_policy: ClaimStageCrashRepetitionPolicy,
    },
    /// A non-compensable (`Resumable` or `Terminal`) stage was placed upstream of or concurrent with a refusal-capable stage.
    NonCompensableStageBeforeRefusalCapableStage {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Non-compensable finality mode violating DAG ordering.
        finality_mode: ClaimStageFinalityMode,
    },
    /// A post-admission refusal-capable claim stage was placed downstream of or concurrent with a non-compensable irreversible stage.
    RefusalCapableStageAfterNonCompensableStage {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
    },
    /// A `Compensable` claim stage omitted its finalizer or compensation wiring in the admitted plan.
    CompensableWiringMissingInPlan {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Whether the plan wired an idempotent finalizer.
        finalizer_wired: bool,
        /// Whether the plan wired an idempotent compensation.
        compensation_wired: bool,
    },
    /// A non-compensable (`Resumable` or `Terminal`) claim stage carried extraneous finalizer or compensation wiring.
    UnexpectedSagaWiringForNonCompensableStage {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Non-compensable finality mode rejecting saga wiring.
        finality_mode: ClaimStageFinalityMode,
    },
    /// Plan-wired inner capabilities disagree with the member declaration's collaborator set (`IC-05`).
    CollaboratorSetMismatch {
        /// Capabilities declared by the member but missing from plan wiring.
        missing_capabilities: BTreeSet<ClaimStageInnerCapability>,
        /// Capabilities wired in the plan but absent from the member declaration.
        unexpected_capabilities: BTreeSet<ClaimStageInnerCapability>,
    },
    /// Member declaration omits a mandatory inner capability required by `(operation, issuance_handover_policy)`.
    RequiredInnerCapabilityMissing {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Earliest missing mandatory inner capability in canonical ascending `Ord` order.
        capability: ClaimStageInnerCapability,
    },
    /// Plan requested `EncryptedWithCompatibilityProof` handover on a member declaration omitting the handover slots (`CD-06`).
    HandoverNotDeclaredOnMember {
        /// Member identifier lacking declared handover slots.
        member_id: ClaimStageIdentifier,
    },
    /// Release compatibility set disallows the plan's `CAIP-2` chain namespace (`IC-05`, `PC-03`).
    ReleaseFormDisallowsChainNamespace {
        /// Active release compatibility-set form descriptor.
        release_form: ReleaseCompatibilitySetFormDescriptor,
        /// Disallowed settlement `CAIP-2` chain namespace.
        caip2_namespace: Caip2ChainNamespace,
    },
    /// `PublishSuccessor` omitted `declared_sidecar_count` (`PC-05`, `CD-06`, `LC-09`).
    MissingSuccessorSidecarCount {
        /// Required count matching `plan_parameters.live_parameter_set_count()`.
        expected_live_set_count: u16,
    },
    /// `PublishSuccessor` declared a sidecar root count disagreeing with `live_parameter_set_count`.
    SuccessorSidecarCountMismatch {
        /// Expected sidecar root count matching `live_parameter_set_count`.
        expected_live_set_count: u16,
        /// Actual sidecar root count declared in acceptance plan parameters.
        actual_sidecar_count: u16,
    },
    /// A non-`PublishSuccessor` operation supplied an extraneous `declared_sidecar_count`.
    UnexpectedSuccessorSidecarCount {
        /// Non-successor claim-stage operation.
        operation: ClaimStageOperation,
        /// Extraneous sidecar root count supplied in acceptance plan parameters.
        actual_sidecar_count: u16,
    },
    /// An input-form map entry keyed a descriptor belonging to a different [`ClaimStageInputSlot`].
    InputSlotKeyMismatch {
        /// Key slot stored in `input_forms.slots`.
        map_slot: ClaimStageInputSlot,
        /// Actual slot projected from the mapped descriptor.
        descriptor_slot: ClaimStageInputSlot,
    },
    /// Input-form bundle omitted a required input slot for `(operation, issuance_handover_policy)`.
    MissingRequiredInputSlot {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Earliest missing required input slot in ascending `Ord` order.
        slot: ClaimStageInputSlot,
    },
    /// Input-form bundle supplied an extraneous or cross-operation input slot.
    UnexpectedInputSlot {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Earliest extraneous input slot in ascending `Ord` order.
        slot: ClaimStageInputSlot,
    },
    /// `Voucher` or `Intent` input descriptor carried an unexpected explicit replay-keying mode (`X33`).
    InvalidReplayKeyingMode {
        /// Input slot whose replay-keying mode failed validation.
        slot: ClaimStageInputSlot,
        /// Required explicit replay-keying mode for `slot`.
        expected_mode: ReplayKeyingModeIdentifier,
        /// Actual replay-keying mode supplied in the descriptor.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// `Voucher` or `Intent` input descriptor carried an unexpected single-use material classification.
    InvalidSingleUseMaterialKind {
        /// Input slot whose single-use material kind failed validation.
        slot: ClaimStageInputSlot,
        /// Required payload-length-independent single-use material kind.
        expected_kind: PublicSingleUseMaterialKind,
        /// Actual single-use material kind supplied in the descriptor.
        actual_kind: PublicSingleUseMaterialKind,
    },
    /// `Intent` input descriptor's `caip2_namespace` or `intent_form.caip2_namespace()` disagreed with the plan namespace.
    IntentChainNamespaceMismatch {
        /// Settlement `CAIP-2` chain namespace declared by stage plan parameters.
        expected_namespace: Caip2ChainNamespace,
        /// Supplied signed-intent form descriptor.
        intent_form: SignedIntentFormDescriptor,
        /// Disagreeing `CAIP-2` chain namespace observed on the intent slot.
        actual_namespace: Caip2ChainNamespace,
    },
    /// `Intent` input descriptor carried an `IntentActionKind` disagreeing with `operation.primary_intent_action()`.
    IntentActionMismatch {
        /// Target claim-stage operation.
        operation: ClaimStageOperation,
        /// Expected signed-intent action kind for `operation`.
        expected_action: IntentActionKind,
        /// Actual signed-intent action kind supplied in the descriptor.
        actual_action: IntentActionKind,
    },
    /// `EscrowHashCard` input descriptor's `hash_card_form.authority_posture()` disagreed with `authority_posture`.
    EscrowHashCardPostureMismatch {
        /// Supplied deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Disagreeing deployment authority posture supplied alongside `hash_card_form`.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// `EscrowHashCard` plaintext-root disclosure mode is disallowed by `hash_card_form` or outside `ChainPq` lattice suites.
    EscrowHashCardDisclosureDisallowed {
        /// Supplied deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Disallowed Option C1 plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// `ClaimEscrow` requires an existing `FirstFinderEscrow` hash card (`PC-03`, `PC-04`, `PC-05`).
    ClaimEscrowRequiresFirstFinderEscrowCard {
        /// Non-escrow authority posture observed on `EscrowHashCard`.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// `EscrowHashCard` chain-forms profile disagreed with the plan's `CAIP-2` chain namespace.
    EscrowHashCardChainMismatch {
        /// Settlement `CAIP-2` chain namespace declared by stage plan parameters.
        plan_namespace: Caip2ChainNamespace,
        /// Expected chain-forms profile for `plan_namespace`.
        expected_chain_forms: SuiteChainFormsIdentifier,
        /// Actual chain-forms profile supplied on `EscrowHashCard`.
        actual_chain_forms: SuiteChainFormsIdentifier,
    },
    /// Release compatibility set disallows a compatibility statement form derived from the supplied input descriptors.
    ReleaseFormDisallowsCompatibilityStatement {
        /// Active release compatibility-set form descriptor.
        release_form: ReleaseCompatibilitySetFormDescriptor,
        /// Disallowed compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Chain-forms profile disallows the supplied compatibility statement form (`ChainPq` excludes `ClassicalPairingLaunch`).
    ChainFormsDisallowsStatementForm {
        /// Active chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// `Voucher` form disagreed with the expected `CT-CLAIM-VOUCHER-V1` chain form for `plan_namespace` (`PC-03`).
    VoucherChainFormMismatch {
        /// Settlement `CAIP-2` chain namespace declared by stage plan parameters.
        plan_namespace: Caip2ChainNamespace,
        /// Expected `ClaimVoucherFormDescriptor` for `plan_namespace`.
        expected_voucher_form: ClaimVoucherFormDescriptor,
        /// Actual `ClaimVoucherFormDescriptor` supplied on `Voucher`.
        actual_voucher_form: ClaimVoucherFormDescriptor,
    },
    /// `Voucher` carried a `claim_set_root_form` outside `MerkleRootForm::ClaimSet` (`PC-06`).
    InvalidClaimSetRootForm {
        /// Disallowed Merkle root form supplied on `Voucher`.
        actual_form: MerkleRootForm,
    },
    /// `ClaimantParameterSet` lifecycle action disagreed with stage plan parameters (`PC-05`, `CD-06`, `LC-09`).
    ParameterSetLifecycleMismatch {
        /// Input slot whose parameter-set lifecycle action mismatched.
        slot: ClaimStageInputSlot,
        /// Expected parameter-set lifecycle action declared by stage plan parameters.
        expected_action: ParameterSetLifecycleAction,
        /// Actual parameter-set lifecycle action supplied in the descriptor.
        actual_action: ParameterSetLifecycleAction,
    },
    /// Chain-forms profile disallows the algebraic capability choice of a parameter set, handover secret, or sidecar entry.
    ChainFormsDisallowsCapabilityChoice {
        /// Input slot carrying the disallowed algebraic capability choice.
        slot: ClaimStageInputSlot,
        /// Active chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed algebraic capability choice.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// `ClaimantPqAnchor` carried a signature scheme other than `ML-DSA-87` (`PC-03`, `X33`).
    NonMlDsa87ClaimantAnchor {
        /// Non-`MlDsa87` signature scheme observed on `ClaimantPqAnchor`.
        actual_scheme: SignatureSchemeId,
    },
    /// `VerifierKey` handshake key-commitment form disallows `verifier_scheme` (`PC-07`).
    VerifierKeyFormDisallowsScheme {
        /// Supplied handshake key-commitment form descriptor.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
        /// Disallowed verifier signature scheme.
        verifier_scheme: SignatureSchemeId,
    },
    /// `VerifierKey` signature scheme is incompatible with `Voucher.voucher_form` (`PC-03`, `PC-07`, `X33`).
    VerifierKeySchemeIncompatibleWithVoucher {
        /// Active `CT-CLAIM-VOUCHER-V1` voucher form descriptor.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Incompatible verifier signature scheme.
        verifier_scheme: SignatureSchemeId,
    },
    /// `HandoverSecret` carried a material kind other than `IssuanceSecret` or custody class other than `CustodyProtected` (`CD-06`).
    InvalidHandoverSecretCustody {
        /// Observed secret material kind.
        actual_material_kind: SecretMaterialKind,
        /// Observed secret custody class.
        actual_custody_class: SecretCustodyClass,
    },
    /// `HandoverSecret` carried a single-use scope other than `AssetScope` (`CD-06`).
    InvalidHandoverSingleUseScope {
        /// Observed non-`AssetScope` single-use scope.
        actual_scope: SingleUseScope,
    },
    /// `HandoverSecret` issuance secret form did not carry `IdentityScope::Asset` (`CD-06`).
    HandoverIssuanceSecretRequiresAssetScope {
        /// Supplied non-asset issuance-secret form descriptor.
        issuance_secret_form: IssuanceSecretFormDescriptor,
    },
    /// `HandoverSecret` envelope public key used a non-recipient-delivery algebra (`Q17g` pairwise refused, `CD-06`).
    HandoverEnvelopeAlgebraMustBeRecipientDelivery {
        /// Disallowed envelope algebra identifier.
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// `HandoverProof` proof form disagreed with `statement_form.expected_proof_form()` (`CD-06`).
    HandoverProofFormMismatch {
        /// Supplied handover delivery statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
        /// Proof form required by `statement_form`.
        expected_proof_form: DeliveryProofFormDescriptor,
        /// Actual proof form supplied on `HandoverProof`.
        actual_proof_form: DeliveryProofFormDescriptor,
    },
    /// `HandoverProof` verifier form disagreed with `statement_form.verifier_form()` (`CD-06`).
    HandoverVerifierFormMismatch {
        /// Supplied handover delivery statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
        /// Verifier form required by `statement_form`.
        expected_verifier_form: VerifierForm,
        /// Actual verifier form supplied on `HandoverProof`.
        actual_verifier_form: VerifierForm,
    },
    /// `HandoverProof` statement credential form disagreed with `HandoverSecret` issuance secret credential form (`CD-06`).
    HandoverSecretProofCredentialMismatch {
        /// Credential form of `HandoverSecret.issuance_secret_form`.
        issuance_secret_credential_form: CredentialForm,
        /// Credential form of `HandoverProof.statement_form`.
        proof_credential_form: CredentialForm,
    },
    /// `HandoverProof` statement envelope algebra disagreed with `HandoverSecret` handover envelope algebra (`CD-06`).
    HandoverEnvelopeAlgebraMismatch {
        /// Envelope algebra of `HandoverSecret.handover_envelope_form`.
        handover_envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Envelope algebra of `HandoverProof.statement_form`.
        proof_envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// `SidecarBundle` mutation policy disagreed with stage plan parameters (`LC-09`).
    SidecarMutationPolicyMismatch {
        /// Expected sidecar mutation policy declared by stage plan parameters.
        expected_policy: SidecarMutationPolicy,
        /// Actual sidecar mutation policy supplied on `SidecarBundle`.
        actual_policy: SidecarMutationPolicy,
    },
    /// `SidecarBundle` capsule form disagreed with `sidecar_entry_form.capsule_form()` (`LC-09`).
    SidecarCapsuleFormMismatch {
        /// Supplied sidecar entry form descriptor.
        sidecar_entry_form: SidecarEntryFormDescriptor,
        /// Capsule form required by `sidecar_entry_form`.
        expected_capsule_form: CapsuleFormDescriptor,
        /// Actual capsule form supplied on `SidecarBundle`.
        actual_capsule_form: CapsuleFormDescriptor,
    },
    /// `SidecarBundle` wrapping suite disagreed with `sidecar_entry_form.wrap_suite()` (`LC-09`).
    SidecarWrapSuiteMismatch {
        /// Supplied sidecar entry form descriptor.
        sidecar_entry_form: SidecarEntryFormDescriptor,
        /// Wrapping suite required by `sidecar_entry_form`.
        expected_wrap_suite: SidecarWrapSuiteIdentifier,
        /// Actual wrapping suite supplied on `SidecarBundle`.
        actual_wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// `SidecarBundle` carried a `sidecar_root_form` outside `MerkleRootForm::Sidecar` (`LC-09`).
    InvalidSidecarRootForm {
        /// Disallowed Merkle root form supplied on `SidecarBundle`.
        actual_form: MerkleRootForm,
    },
    /// `SidecarBundle` on `ChainPq` or under a lattice capability choice required `CtMerkle512_4kV1` (`LC-09`).
    CtMerkle512RequiredForSidecar {
        /// Active chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Sidecar entry algebraic capability choice.
        capability_choice: AlgebraicCapabilityChoice,
        /// Disallowed non-`CtMerkle512_4kV1` commitment scheme.
        actual_scheme: CommitmentSchemeId,
    },
    /// `SidecarBundle` locator scope was not `SwarmLocatorScope::DeploymentSidecar` (`LC-09`).
    InvalidSidecarLocatorScope {
        /// Disallowed swarm locator form supplied on `SidecarBundle`.
        actual_form: SwarmLocatorForm,
    },
    /// `SidecarBundle` locator commitment scheme disagreed with `sidecar_root_form` scheme (`LC-09`).
    SidecarLocatorSchemeMismatch {
        /// Commitment scheme of `sidecar_root_form`.
        sidecar_root_scheme: CommitmentSchemeId,
        /// Commitment scheme of `sidecar_locator_form`.
        locator_scheme: CommitmentSchemeId,
    },
    /// `SuccessorDeployment` single-use descriptor disagreed with `deployment_id_form.single_use_form_descriptor()` (`PC-05`).
    SuccessorDeploymentIdSingleUseMismatch {
        /// Supplied successor deployment-ID form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Disagreeing single-use form descriptor supplied on `SuccessorDeployment`.
        actual_form: SingleUseFormDescriptor,
    },
    /// `SuccessorDeployment` piece-geometry counter layout disagreed with `piece_group_key_form.counter_layout()` (`PC-05`).
    SuccessorCounterLayoutMismatch {
        /// Counter layout projected from `piece_geometry_form`.
        geometry_layout: CounterLayout,
        /// Counter layout projected from `piece_group_key_form`.
        piece_group_key_layout: CounterLayout,
    },
    /// `SuccessorDeployment` ciphertext locator scope was not `SwarmLocatorScope::DeploymentCiphertext` (`PC-05`).
    InvalidSuccessorCiphertextLocatorScope {
        /// Disallowed swarm locator form supplied on `SuccessorDeployment`.
        actual_form: SwarmLocatorForm,
    },
    /// `SuccessorDeployment` ciphertext locator scheme disagreed with `SidecarBundle` root scheme (`PC-05`, `LC-09`).
    SuccessorCiphertextSidecarSchemeMismatch {
        /// Commitment scheme of `SuccessorDeployment.ciphertext_locator_form`.
        ciphertext_scheme: CommitmentSchemeId,
        /// Commitment scheme of `SidecarBundle.sidecar_root_form`.
        sidecar_scheme: CommitmentSchemeId,
    },
    /// Supplied input form descriptor is not explicitly accepted by the selected member declaration (`IC-05`).
    InputFormNotAcceptedByDeclaration {
        /// Earliest input slot in ascending `Ord` order carrying an unaccepted descriptor.
        slot: ClaimStageInputSlot,
        /// Input form descriptor absent from `declaration.accepted_input_forms()`.
        actual_form: ClaimStageInputFormDescriptor,
    },
    /// Computed output form descriptor is not explicitly emitted by the selected member declaration (`IC-05`).
    OutputFormNotEmittedByDeclaration {
        /// Earliest output slot in ascending `Ord` order carrying an undeclared computed output form.
        slot: ClaimStageOutputSlot,
        /// Computed output form descriptor absent from `declaration.emitted_output_forms()`.
        computed_form: ClaimStageOutputFormDescriptor,
    },
    /// `ReplacementDelivery` carried a `DeliveryPurpose` other than `DeliveryPurpose::Replacement` (`CD-06`).
    InvalidReplacementDeliveryPurpose {
        /// Disallowed delivery purpose observed on `ReplacementDelivery`.
        actual_purpose: DeliveryPurpose,
    },
    /// `ReplacementDelivery` carried an interval form other than `IntervalIndexFormDescriptor::PostGenesisPositive` (`CD-06`).
    InvalidReplacementIntervalForm {
        /// Disallowed interval index form observed on `ReplacementDelivery`.
        actual_form: IntervalIndexFormDescriptor,
    },
    /// `ReplacementDelivery` entitlement form disagreed with `chain_forms.entitlement_form()` (`CD-06`).
    ReplacementEntitlementFormMismatch {
        /// Active chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Expected entitlement identifier form for `chain_forms`.
        expected_entitlement_form: EntitlementIdFormDescriptor,
        /// Actual entitlement identifier form supplied on `ReplacementDelivery`.
        actual_entitlement_form: EntitlementIdFormDescriptor,
    },
    /// `ReplacementDelivery` credential form disagreed with the claimant's registered parameter set (`CD-06`).
    ReplacementCredentialFormMismatch {
        /// Credential form projected from `ClaimantParameterSet.parameter_set_form`.
        expected_credential_form: CredentialForm,
        /// Actual credential form projected from `ReplacementDelivery.credential_form`.
        actual_credential_form: CredentialForm,
    },
    /// `ReplacementDelivery` statement form disagreed with the target credential form or disallowed `Replacement` (`CD-06`).
    ReplacementStatementFormMismatch {
        /// Expected credential form projected from `ClaimantParameterSet.parameter_set_form`.
        expected_credential_form: CredentialForm,
        /// Actual delivery statement form supplied on `ReplacementDelivery`.
        actual_statement_form: DeliveryStatementFormDescriptor,
    },
    /// `ReplacementDelivery` proof form disagreed with `statement_form.expected_proof_form()` (`CD-06`).
    ReplacementProofFormMismatch {
        /// Supplied replacement delivery statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
        /// Proof form required by `statement_form`.
        expected_proof_form: DeliveryProofFormDescriptor,
        /// Actual proof form supplied on `ReplacementDelivery`.
        actual_proof_form: DeliveryProofFormDescriptor,
    },
    /// `ReplacementDelivery` envelope form disagreed with `statement_form.envelope_form()` (`CD-06`).
    ReplacementEnvelopeFormMismatch {
        /// Supplied replacement delivery statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
        /// Envelope form required by `statement_form`.
        expected_envelope_form: EnvelopeProductFormDescriptor,
        /// Actual envelope form supplied on `ReplacementDelivery`.
        actual_envelope_form: EnvelopeProductFormDescriptor,
    },
    /// `ReplacementDelivery` wrap-coins form disagreed with `WrapCoinsFormDescriptor::from_envelope_form(envelope_form)` (`CD-06`).
    ReplacementWrapCoinsFormMismatch {
        /// Active replacement delivery envelope form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
        /// Wrap-coins form required by `envelope_form`.
        expected_wrap_coins_form: WrapCoinsFormDescriptor,
        /// Actual wrap-coins form supplied on `ReplacementDelivery`.
        actual_wrap_coins_form: WrapCoinsFormDescriptor,
    },
    /// `ReplacementDelivery` reissue witness form disagreed with `ReissueWitnessFormDescriptor::resolve` (`CD-06`).
    ReplacementWitnessFormMismatch {
        /// Expected `MintIssuance` replacement witness form for the target credential form.
        expected_witness_form: ReissueWitnessFormDescriptor,
        /// Actual reissue witness form supplied on `ReplacementDelivery`.
        actual_witness_form: ReissueWitnessFormDescriptor,
    },
}
