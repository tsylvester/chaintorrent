//! Uniquely owned, secret-free, thread-safe pre-run composition refusal error [`DeliveryStageCompositionRefusal`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};

use crate::declaration::{
    DeliveryStageFinalityMode, DeliveryStageFormDescriptor, DeliveryStageIdentifier,
    DeliveryStageInnerFamilyRole, DeliveryStageInputSlot, DeliveryStageOperationKind,
    DeliveryStageRefusalCapability,
};

use super::interface::DeliveryStageInputSlotForm;

/// Uniquely owned, secret-free pre-run composition refusal error returned by [`super::admit_delivery_stage_composition`] (`IC-05`, `CD-01` to `CD-06`, `CD-08`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CD-08, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: DeliveryStageCompositionRefusal formats secret-free diagnostics and returns None from std::error::Error::source.
/// // Arrange: HolderAssistedGrantRefusedForEntitlementScope refusal error.
/// // Act: render Display text and query Error::source().
/// // Assert: Display contains canonical slot and scope spellings and source() is None.
/// use std::error::Error;
/// use delivery_stage_port::acceptance::DeliveryStageCompositionRefusal;
/// use delivery_stage_port::declaration::DeliveryStageInputSlot;
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let refusal = DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
///     slot: DeliveryStageInputSlot::DeliveryStatement,
///     actual_scope: IdentityScope::Entitlement,
/// };
///
/// // Act
/// let message = refusal.to_string();
/// let source = refusal.source();
///
/// // Assert
/// assert!(message.contains("delivery_statement"));
/// assert!(message.contains("entitlement_scope"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStageCompositionRefusal {
    /// Selected delivery form is absent from the member's declared `accepted_forms` set (`IC-05`).
    UnacceptedDeliveryForm {
        /// Member identifier from the static declaration.
        member_id: DeliveryStageIdentifier,
        /// Rejected delivery-stage form descriptor.
        form: DeliveryStageFormDescriptor,
    },
    /// Plan's wired inner family roles disagree with the member's declared collaborator set (`IC-05`).
    CollaboratorSetMismatch {
        /// Inner capability-family roles declared by the member.
        declared_roles: BTreeSet<DeliveryStageInnerFamilyRole>,
        /// Inner capability-family roles wired by the plan.
        wired_roles: BTreeSet<DeliveryStageInnerFamilyRole>,
    },
    /// Plan's release compatibility-set form is absent from the member's `admitted_release_forms` (`IC-05`).
    ReleaseFormNotAdmitted {
        /// Rejected release compatibility-set form descriptor.
        release_form: ReleaseCompatibilitySetFormDescriptor,
    },
    /// Plan's compatibility-statement form disagrees with the selected delivery form's algebraic capability choice (`IC-05`).
    CompatibilityStatementFormMismatch {
        /// Compatibility-statement form required by the selected delivery form.
        expected_form: CompatibilityStatementFormDescriptor,
        /// Compatibility-statement form supplied on plan parameters.
        actual_form: CompatibilityStatementFormDescriptor,
    },
    /// Active release compatibility-set form disallows the compatibility statement or classical `Evm` chain profile (`IC-05`).
    ReleaseFormDisallowsCompatibilityStatement {
        /// Active release compatibility-set form descriptor.
        release_form: ReleaseCompatibilitySetFormDescriptor,
        /// Disallowed compatibility-statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Chain-forms profile of the selected delivery form.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Proof-bearing delivery operation lacks a bound on-chain `AdapterRegistry` verifier form (`CD-03`).
    MissingVerifierForm {
        /// Operation kind requiring a verifier binding.
        operation_kind: DeliveryStageOperationKind,
        /// Required verifier form projected from the delivery statement.
        expected_verifier_form: VerifierForm,
    },
    /// Non-proof delivery operation received an extraneous verifier-form binding (`CD-03`, `CD-04`, `CD-06`).
    UnexpectedVerifierForm {
        /// Operation kind forbidding a verifier binding.
        operation_kind: DeliveryStageOperationKind,
        /// Extraneous verifier form supplied on plan parameters.
        unexpected_verifier_form: VerifierForm,
    },
    /// Plan's verifier-form binding disagrees with the selected delivery statement's verifier form (`CD-03`).
    VerifierFormMismatch {
        /// Operation kind whose verifier form mismatched.
        operation_kind: DeliveryStageOperationKind,
        /// Verifier form required by the delivery statement.
        expected_verifier_form: VerifierForm,
        /// Verifier form supplied on plan parameters.
        actual_verifier_form: VerifierForm,
    },
    /// Ownership-mutating delivery operation lacks the `LC-11` delivery-only ownership guard (`LC-11`).
    DeliveryOnlyOwnershipGuardRequired {
        /// Operation kind requiring delivery-only ownership guard enforcement.
        operation_kind: DeliveryStageOperationKind,
    },
    /// Non-compensable `Terminal` or `Resumable` stage stands upstream of or concurrent with another refusal-capable stage (`LC-11`, `IC-05`).
    NonCompensableStageBeforeRefusalCapableStage {
        /// Operation kind placed ahead of or concurrent with a refusal-capable stage.
        operation_kind: DeliveryStageOperationKind,
        /// Declared non-compensable finality mode (`Terminal` or `Resumable`).
        finality_mode: DeliveryStageFinalityMode,
    },
    /// Post-admission refusal-capable stage stands downstream of or concurrent with a non-compensable irreversible stage (`LC-11`, `IC-05`).
    RefusalCapableStageAfterNonCompensableStage {
        /// Operation kind carrying post-admission refusal capability.
        operation_kind: DeliveryStageOperationKind,
        /// Declared post-admission refusal capability (`PreEffectOnly` or `MayFollowOwnEffect`).
        refusal_capability: DeliveryStageRefusalCapability,
    },
    /// `Compensable` delivery stage lacks wired idempotent finalizer or compensation in the plan (`LC-11`, `IC-05`).
    CompensableWiringMissingInPlan {
        /// Compensable operation kind missing saga wiring.
        operation_kind: DeliveryStageOperationKind,
        /// Whether the plan wired the idempotent finalizer.
        finalizer_wired: bool,
        /// Whether the plan wired the idempotent compensation.
        compensation_wired: bool,
    },
    /// Non-compensable `Terminal` or `Resumable` stage carries extraneous finalizer or compensation wiring (`LC-11`, `IC-05`).
    UnexpectedSagaWiringForNonCompensableStage {
        /// Non-compensable operation kind receiving unexpected saga wiring.
        operation_kind: DeliveryStageOperationKind,
        /// Declared non-compensable finality mode (`Terminal` or `Resumable`).
        finality_mode: DeliveryStageFinalityMode,
    },
    /// Requested execution idempotency scope disagrees with the member's declared primary scope (`IC-05`).
    ExecutionScopeMismatch {
        /// Operation kind whose execution scope disagreed.
        operation_kind: DeliveryStageOperationKind,
        /// Primary execution scope declared by the member.
        declared_scope: ExecutionIdempotencyScopeKind,
        /// Execution scope requested by the plan.
        requested_scope: ExecutionIdempotencyScopeKind,
    },
    /// Input-slot map key disagrees with the slot projected by its descriptor variant (`IC-05`).
    InputSlotKeyMismatch {
        /// Slot key present in `DeliveryStageInputForms::slots`.
        map_slot: DeliveryStageInputSlot,
        /// Slot projected by `DeliveryStageInputSlotForm::input_slot`.
        descriptor_slot: DeliveryStageInputSlot,
    },
    /// Holder `reissue` operation (`ResaleTransfer` or `AssetScopeGrant`) received forbidden `IssuanceSecret` (`CD-02`, `CD-05`).
    ForbiddenIssuanceSecretForReissueOperation {
        /// Holder reissue operation kind refusing `IssuanceSecret`.
        operation_kind: DeliveryStageOperationKind,
    },
    /// Required input slot for the selected delivery operation is absent (`IC-05`, `CD-01`, `CD-02`, `CD-04`, `CD-05`, `CD-06`).
    MissingRequiredInputSlot {
        /// Operation kind missing a mandatory input slot.
        operation_kind: DeliveryStageOperationKind,
        /// First missing required input slot in ascending canonical order.
        slot: DeliveryStageInputSlot,
    },
    /// Extraneous or cross-mode input slot is present on `DeliveryStageInputForms::slots` (`IC-05`, `CD-02`, `CD-04`, `CD-06`).
    UnexpectedInputSlot {
        /// Operation kind rejecting the extraneous input slot.
        operation_kind: DeliveryStageOperationKind,
        /// First extraneous input slot in ascending canonical order.
        slot: DeliveryStageInputSlot,
    },
    /// Holder-assisted `AssetScopeGrant` input slot carries `IdentityScope::Entitlement` or `SingleUseScope::EntitlementScope` (`CD-08`, `CD-05`).
    HolderAssistedGrantRefusedForEntitlementScope {
        /// First offending input slot in ascending canonical order.
        slot: DeliveryStageInputSlot,
        /// Violating identity scope (`IdentityScope::Entitlement`).
        actual_scope: IdentityScope,
    },
    /// Escrow `IssuanceSecretHandover` input slot carries `IdentityScope::Entitlement` or `SingleUseScope::EntitlementScope` (`CD-06`, `CD-08`).
    EscrowHandoverRequiresAssetScope {
        /// First offending input slot in ascending canonical order.
        slot: DeliveryStageInputSlot,
        /// Violating identity scope (`IdentityScope::Entitlement`).
        actual_scope: IdentityScope,
    },
    /// Secret-bearing input slot disagrees with its expected [`SecretCustodyClass`] or [`SecretMaterialKind`] (`IC-05`).
    SecretCustodyMismatch {
        /// Offending secret-bearing input slot.
        slot: DeliveryStageInputSlot,
        /// Expected secret custody class for `slot`.
        expected_custody_class: SecretCustodyClass,
        /// Supplied secret custody class.
        actual_custody_class: SecretCustodyClass,
        /// Expected secret material kind for `slot`.
        expected_material_kind: SecretMaterialKind,
        /// Supplied secret material kind.
        actual_material_kind: SecretMaterialKind,
    },
    /// Single-use input slot disagrees with its expected [`SingleUseScope`] or [`SingleUsePayloadKind`] (`IC-05`, `CD-08`).
    SingleUseDescriptorMismatch {
        /// Offending single-use input slot.
        slot: DeliveryStageInputSlot,
        /// Expected single-use scope.
        expected_scope: SingleUseScope,
        /// Supplied single-use scope.
        actual_scope: SingleUseScope,
        /// Expected single-use payload confidentiality kind.
        expected_payload_kind: SingleUsePayloadKind,
        /// Supplied single-use payload confidentiality kind.
        actual_payload_kind: SingleUsePayloadKind,
    },
    /// Signed-intent or claim-voucher replay-keying mode disagrees with its slot discipline (`IC-05`, `CD-01`, `CD-02`, `CD-05`, `CD-06`).
    ReplayKeyingModeMismatch {
        /// Offending `SignedIntent` or `ClaimVoucher` input slot.
        slot: DeliveryStageInputSlot,
        /// Expected monotonic replay-keying mode.
        expected_mode: ReplayKeyingModeIdentifier,
        /// Supplied replay-keying mode.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Priced mint `PaymentAsset` slot carries non-`CAIP-19` `PaymentAssetIdFormDescriptor::Digest` (`CD-01`, `LC-11`).
    PricedMintRequiresCaip19PaymentAsset {
        /// Rejected payment-asset form descriptor.
        actual_form: PaymentAssetIdFormDescriptor,
    },
    /// Claim `SidecarAddition` deployment hash-card form is incompatible with source scope, chain forms, or claimant capability (`CD-06`, `CD-08`).
    IncompatibleSidecarAdditionHashCard {
        /// Rejected deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Settlement chain-forms profile of the claim-lineage operation.
        chain_forms: SuiteChainFormsIdentifier,
        /// Identity scope of the source parameter-set form.
        source_identity_scope: IdentityScope,
        /// Algebraic capability choice of the claimant parameter-set form.
        claimant_capability: AlgebraicCapabilityChoice,
    },
    /// Claim `SidecarAddition` `SidecarMerkleRoot` input slot is not a `Sidecar` root matching `expected_scheme_id` (`CD-06`).
    SidecarMerkleRootFormRefused {
        /// Required sidecar Merkle commitment scheme.
        expected_scheme_id: CommitmentSchemeId,
        /// Rejected Merkle-root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Exact-form input slot descriptor disagrees with the expected closed form derived from `selected_form` (`IC-05`, `CD-01` to `CD-06`, `LC-11`).
    InputSlotFormMismatch {
        /// Operation kind whose input slot form mismatched.
        operation_kind: DeliveryStageOperationKind,
        /// Offending input slot in ascending canonical order.
        slot: DeliveryStageInputSlot,
        /// Expected closed input-slot form descriptor.
        expected_form: DeliveryStageInputSlotForm,
        /// Supplied closed input-slot form descriptor.
        actual_form: DeliveryStageInputSlotForm,
    },
}
