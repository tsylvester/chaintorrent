//! Public slot-form descriptors, finality-ordering context, plan parameters, input/output form bundles, and named acceptance signature aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    DeliveryStageFinalityDeclaration, DeliveryStageFormDescriptor, DeliveryStageIdentifier,
    DeliveryStageInnerFamilyRole, DeliveryStageInputSlot, DeliveryStageMemberDeclaration,
    DeliveryStageOperationKind, DeliveryStageOutputInheritance, DeliveryStageOutputSlot,
};

use super::interface_error::DeliveryStageCompositionRefusal;

/// Closed per-slot form descriptor sum for delivery-stage inputs, declared in ascending [`DeliveryStageInputSlot`] order (`IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-INPUT-SLOT-FORM-PROJECTION, BRANCH-CLOSED-SET-ORDER
/// // Contract: DeliveryStageInputSlotForm::input_slot projects the exact DeliveryStageInputSlot and derived Ord agrees with slot order.
/// // Arrange: ParameterSet and TargetInterval input-slot form descriptors.
/// // Act: project input_slot() and compare both descriptors with Ord.
/// // Assert: projected slots match ParameterSet and TargetInterval and ParameterSet orders before TargetInterval.
/// use delivery_stage_port::acceptance::DeliveryStageInputSlotForm;
/// use delivery_stage_port::declaration::DeliveryStageInputSlot;
/// use protocol_products::credential_forms::ParameterSetFormDescriptor;
/// use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
///
/// // Arrange
/// let param_set = DeliveryStageInputSlotForm::ParameterSet(
///     ParameterSetFormDescriptor::C12MpCat5Asset,
/// );
/// let interval = DeliveryStageInputSlotForm::TargetInterval(
///     IntervalIndexFormDescriptor::GenesisZero,
/// );
///
/// // Act
/// let param_slot = param_set.input_slot();
/// let interval_slot = interval.input_slot();
///
/// // Assert
/// assert_eq!(param_slot, DeliveryStageInputSlot::ParameterSet);
/// assert_eq!(interval_slot, DeliveryStageInputSlot::TargetInterval);
/// assert!(param_set < interval);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageInputSlotForm {
    /// Deployment hash-card form descriptor (`DeploymentHashCard`).
    DeploymentHashCard(DeploymentHashCardFormDescriptor),
    /// Credential-KEM parameter-set form descriptor (`ParameterSet`).
    ParameterSet(ParameterSetFormDescriptor),
    /// Single-use custody-protected issuance-secret form descriptor (`IssuanceSecret`).
    IssuanceSecret {
        /// Issuance-secret product form descriptor.
        form: IssuanceSecretFormDescriptor,
        /// Single-use scope enforced on the wrapper.
        single_use_scope: SingleUseScope,
        /// Secret custody class enforced on the underlying secret wrapper.
        custody_class: SecretCustodyClass,
        /// Secret material kind enforced on the underlying secret wrapper.
        material_kind: SecretMaterialKind,
    },
    /// Memory-only holder decrypted-credential form descriptor (`HolderCredential`).
    HolderCredential {
        /// Credential product form descriptor.
        form: CredentialProductFormDescriptor,
        /// Secret custody class enforced on the underlying secret wrapper.
        custody_class: SecretCustodyClass,
        /// Secret material kind enforced on the underlying secret wrapper.
        material_kind: SecretMaterialKind,
    },
    /// Single-use memory-only reissue-witness form descriptor (`ReissueWitness`).
    ReissueWitness {
        /// Reissue-witness product form descriptor.
        form: ReissueWitnessFormDescriptor,
        /// Single-use scope enforced on the wrapper.
        single_use_scope: SingleUseScope,
        /// Secret custody class enforced on the underlying secret wrapper.
        custody_class: SecretCustodyClass,
        /// Secret material kind enforced on the underlying secret wrapper.
        material_kind: SecretMaterialKind,
    },
    /// Recipient envelope public-key form descriptor (`RecipientEnvelopeKey`).
    RecipientEnvelopeKey(EnvelopePublicKeyFormDescriptor),
    /// Chained author envelope public-key form descriptor (`AuthorEnvelopeKey`).
    AuthorEnvelopeKey(EnvelopePublicKeyFormDescriptor),
    /// Chained previous credential-envelope form descriptor (`PreviousEnvelope`).
    PreviousEnvelope(EnvelopeProductFormDescriptor),
    /// Single-use memory-only wrap-coins form descriptor (`WrapCoins`).
    WrapCoins {
        /// Wrap-coins product form descriptor.
        form: WrapCoinsFormDescriptor,
        /// Single-use scope enforced on the wrapper.
        single_use_scope: SingleUseScope,
        /// Secret custody class enforced on the underlying secret wrapper.
        custody_class: SecretCustodyClass,
        /// Secret material kind enforced on the underlying secret wrapper.
        material_kind: SecretMaterialKind,
    },
    /// Verifiable delivery-statement form descriptor (`DeliveryStatement`).
    DeliveryStatement(DeliveryStatementFormDescriptor),
    /// Single-use public signed-intent form descriptor (`SignedIntent`).
    SignedIntent {
        /// Signed-intent product form descriptor.
        form: SignedIntentFormDescriptor,
        /// Single-use scope enforced on the wrapper (`SingleUseScope::Unscoped`).
        single_use_scope: SingleUseScope,
        /// Single-use payload confidentiality kind (`SingleUsePayloadKind::Public`).
        payload_kind: SingleUsePayloadKind,
        /// Replay-keying mode (`ReplayKeyingModeIdentifier::IntentCounter`).
        replay_keying_mode: ReplayKeyingModeIdentifier,
    },
    /// Settlement payment-asset form descriptor (`PaymentAsset`).
    PaymentAsset(PaymentAssetIdFormDescriptor),
    /// Single-use public claim-voucher form descriptor (`ClaimVoucher`).
    ClaimVoucher {
        /// Claim-voucher product form descriptor.
        form: ClaimVoucherFormDescriptor,
        /// Single-use scope enforced on the wrapper (`SingleUseScope::Unscoped`).
        single_use_scope: SingleUseScope,
        /// Single-use payload confidentiality kind (`SingleUsePayloadKind::Public`).
        payload_kind: SingleUsePayloadKind,
        /// Replay-keying mode (`ReplayKeyingModeIdentifier::VoucherIdentifier`).
        replay_keying_mode: ReplayKeyingModeIdentifier,
    },
    /// Target interval-index form descriptor (`TargetInterval`).
    TargetInterval(IntervalIndexFormDescriptor),
    /// Claim-lineage sidecar Merkle-root form descriptor (`SidecarMerkleRoot`).
    SidecarMerkleRoot(MerkleRootForm),
}

/// Closed per-slot form descriptor sum for delivery-stage outputs, declared in ascending [`DeliveryStageOutputSlot`] order (`IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-OUTPUT-SLOT-FORM-PROJECTIONS
/// // Contract: DeliveryStageOutputSlotForm projects exact DeliveryStageOutputSlot and OutputSlotCustodyMode (EncryptedSingleUseClaimOnce solely on HandedOverIssuanceSecret).
/// // Arrange: DeliveredEnvelope and HandedOverIssuanceSecret output-slot form descriptors.
/// // Act: project output_slot() and custody_mode() on both variants.
/// // Assert: DeliveredEnvelope projects (DeliveredEnvelope, PublicMultiUse) and HandedOverIssuanceSecret projects (HandedOverIssuanceSecret, EncryptedSingleUseClaimOnce).
/// use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
/// use boundary_wrappers::single_use_wrapper::SingleUseScope;
/// use delivery_stage_port::acceptance::DeliveryStageOutputSlotForm;
/// use delivery_stage_port::declaration::DeliveryStageOutputSlot;
/// use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
/// use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
///
/// // Arrange
/// let delivered = DeliveryStageOutputSlotForm::DeliveredEnvelope(
///     EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
/// );
/// let handover = DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
///     form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
///     single_use_scope: SingleUseScope::AssetScope,
/// };
///
/// // Act
/// let delivered_pair = (delivered.output_slot(), delivered.custody_mode());
/// let handover_pair = (handover.output_slot(), handover.custody_mode());
///
/// // Assert
/// assert_eq!(
///     delivered_pair,
///     (
///         DeliveryStageOutputSlot::DeliveredEnvelope,
///         OutputSlotCustodyMode::PublicMultiUse,
///     )
/// );
/// assert_eq!(
///     handover_pair,
///     (
///         DeliveryStageOutputSlot::HandedOverIssuanceSecret,
///         OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageOutputSlotForm {
    /// Emitted credential-envelope form descriptor (`DeliveredEnvelope`).
    DeliveredEnvelope(EnvelopeProductFormDescriptor),
    /// Emitted delivery-statement form descriptor (`DeliveryStatement`).
    DeliveryStatement(DeliveryStatementFormDescriptor),
    /// Emitted delivery-proof form descriptor (`DeliveryProof`).
    DeliveryProof(DeliveryProofFormDescriptor),
    /// Emitted settled interval-index form descriptor (`SettledInterval`).
    SettledInterval(IntervalIndexFormDescriptor),
    /// Emitted settled payment-asset form descriptor (`SettledPaymentAsset`).
    SettledPaymentAsset(PaymentAssetIdFormDescriptor),
    /// Emitted claim-lineage sidecar Merkle-root form descriptor (`ClaimSidecarRoot`).
    ClaimSidecarRoot(MerkleRootForm),
    /// Emitted single-use claim-once handed-over issuance-secret form descriptor (`HandedOverIssuanceSecret`).
    HandedOverIssuanceSecret {
        /// Handed-over issuance-secret product form descriptor.
        form: IssuanceSecretFormDescriptor,
        /// Single-use scope enforced on the handed-over secret (`SingleUseScope::AssetScope`).
        single_use_scope: SingleUseScope,
    },
    /// Emitted retired source parameter-set form descriptor (`RetiredParameterSet`).
    RetiredParameterSet(ParameterSetFormDescriptor),
}

/// Plan-level DAG finality-ordering predicates, saga wiring posture, execution scope, and `LC-11` delivery-only ownership guard posture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageFinalityOrderingContext {
    /// Whether any downstream or concurrent DAG stage can raise a post-admission refusal.
    pub has_downstream_or_concurrent_refusal_capable_stage: bool,
    /// Whether any upstream or concurrent DAG stage is non-compensable or lacks saga compensation wiring.
    pub has_non_compensable_upstream_or_concurrent_irreversible_stage: bool,
    /// Whether the plan wires an idempotent saga finalizer for this stage.
    pub finalizer_wired_in_plan: bool,
    /// Whether the plan wires an idempotent saga compensation for this stage.
    pub compensation_wired_in_plan: bool,
    /// Requested primary execution idempotency scope (`StageExecution` or `InnerFamilyCall`).
    pub execution_scope_kind: ExecutionIdempotencyScopeKind,
    /// Whether the plan enforces `LC-11` delivery-only ownership transition guards.
    pub enforces_delivery_only_ownership_guard: bool,
}

/// Plan-level delivery-stage selection, release compatibility, collaborator wiring, verifier binding, and finality-ordering parameters (`IC-05`, `CD-03`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStagePlanParams {
    /// Selected closed delivery-stage operation form descriptor.
    pub selected_form: DeliveryStageFormDescriptor,
    /// Active release compatibility-set form descriptor.
    pub release_form: ReleaseCompatibilitySetFormDescriptor,
    /// Active compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Ordered set of inner capability-family roles wired into the stage by the plan.
    pub wired_inner_family_roles: BTreeSet<DeliveryStageInnerFamilyRole>,
    /// Expected on-chain `AdapterRegistry` verifier form (`Some` for proof-bearing operations, `None` otherwise).
    pub expected_verifier_form: Option<VerifierForm>,
    /// Plan-level DAG finality-ordering, saga wiring, execution scope, and `LC-11` ownership guard context.
    pub finality_ordering: DeliveryStageFinalityOrderingContext,
}

/// Ordered map of supplied delivery-stage input-slot form descriptors (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageInputForms {
    /// Supplied input slots keyed in canonical ascending [`DeliveryStageInputSlot`] order.
    pub slots: BTreeMap<DeliveryStageInputSlot, DeliveryStageInputSlotForm>,
}

/// Admitted delivery-stage output form bundle computed purely from member declarations, plan parameters, and input-slot form descriptors (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageOutputForms {
    /// Closed family member identifier projected from the member declaration.
    pub member_id: DeliveryStageIdentifier,
    /// Admitted delivery-stage operation form descriptor.
    pub admitted_form: DeliveryStageFormDescriptor,
    /// Admitted compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Admitted release compatibility-set form descriptor.
    pub release_form: ReleaseCompatibilitySetFormDescriptor,
    /// Admitted delivery-stage operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Static finality declaration governing `operation_kind`.
    pub finality: DeliveryStageFinalityDeclaration,
    /// Verified on-chain verifier form (`Some` for proof-bearing operations, `None` otherwise).
    pub verified_verifier_form: Option<VerifierForm>,
    /// Chain principal-identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Chain entitlement-identifier form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Post-quantum anchor commitment form (`Some(InitialMlDsa87Anchor)` on delivery-verified operations, `None` otherwise).
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Single-use commit mode (`None` on `ArchiveEnvelopePickup`, `HolderAssistedGrantEmission` on `AssetScopeGrant`, `DurableStoreCustody` otherwise).
    pub single_use_commit_mode: Option<SingleUseCommitMode>,
    /// Exact ordered set of single-use input slots consumed by this admitted operation.
    pub consumed_single_use_input_slots: BTreeSet<DeliveryStageInputSlot>,
    /// Exact ordered map of emitted output slots and their closed form descriptors.
    pub output_slots: BTreeMap<DeliveryStageOutputSlot, DeliveryStageOutputSlotForm>,
    /// Durable settlement outcome custody mode for each emitted output slot.
    pub output_custody_modes: BTreeMap<DeliveryStageOutputSlot, OutputSlotCustodyMode>,
    /// Provenance-filtered output inheritances whose source input slot and emitted output slot are both present.
    pub output_inheritances: BTreeSet<DeliveryStageOutputInheritance>,
}

/// Direct return alias for [`super::admit_delivery_stage_composition`] (`IC-05`).
pub type DeliveryStageAcceptanceReturn =
    Result<DeliveryStageOutputForms, DeliveryStageCompositionRefusal>;

/// Named function-pointer signature alias for delivery-stage composition acceptance (`IC-05`).
pub type DeliveryStageAcceptanceFn = fn(
    &DeliveryStageMemberDeclaration,
    DeliveryStagePlanParams,
    DeliveryStageInputForms,
) -> DeliveryStageAcceptanceReturn;
