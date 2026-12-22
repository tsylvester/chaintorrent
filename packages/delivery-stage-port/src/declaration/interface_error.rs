//! Uniquely owned secret-free thread-safe error surface for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ClaimLineageMode, DeliveryStageCrashRepetitionBehavior, DeliveryStageDeclarationDomain,
    DeliveryStageFinalityMode, DeliveryStageInnerFamilyRole, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputInheritance, DeliveryStageOutputSlot,
    DeliveryStageSlotRelation,
};
use super::interface_forms::DeliveryStageFormDescriptor;

/// Uniquely owned secret-free error surfaced by identifier boundary admissions, form descriptors, and static declaration constructors in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStageDeclarationError {
    /// Propagated upstream deployment-identity settlement-tier pricing refusal.
    DeploymentIdentity(DeploymentIdentityError),
    /// Boundary text matched no declared spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain that refused the spelling.
        domain: DeliveryStageDeclarationDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or outside `domain`'s declared range.
    UnknownWireCode {
        /// Identifier domain that refused the wire code.
        domain: DeliveryStageDeclarationDomain,
        /// Unrecognized boundary wire code.
        wire_code: u8,
    },
    /// Statement form does not admit the required [`DeliveryPurpose`] for `operation_kind`.
    PurposeDisallowedForStatementForm {
        /// Delivery-stage operation kind being constructed.
        operation_kind: DeliveryStageOperationKind,
        /// Delivery purpose mandated by `operation_kind`.
        expected_purpose: DeliveryPurpose,
        /// Rejected delivery-statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
    },
    /// Holder-assisted grant authorship was requested under an `IdentityScope::Entitlement` statement form (`CD-08`).
    HolderAssistedGrantRefusedForEntitlementScope {
        /// Statement form carrying the disallowed entitlement scope.
        statement_form: DeliveryStatementFormDescriptor,
        /// Credential form projected from `statement_form`.
        credential_form: CredentialForm,
        /// Disallowed identity scope (`IdentityScope::Entitlement`).
        identity_scope: IdentityScope,
    },
    /// Declared chain-forms profile refuses the suite's algebraic capability choice.
    IncompatibleChainFormsForCapability {
        /// Target settlement chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed algebraic capability choice.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Signed-intent principal form disagrees with `chain_forms.principal_form()`.
    SignedIntentFormMismatch {
        /// Target settlement chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Principal form required by `chain_forms`.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Mismatched signed-intent form descriptor.
        signed_intent_form: SignedIntentFormDescriptor,
    },
    /// Deployment hash-card form violates scope, chain-forms, lattice, or pricing compatibility.
    IncompatibleHashCardForm {
        /// Rejected hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Statement identity scope.
        identity_scope: IdentityScope,
        /// Settlement chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Whether the deployment is priced.
        is_priced: bool,
    },
    /// Priced resale settlement omitted a `CAIP-19` native or contract payment-asset form (`LC-05`).
    PricedSettlementRequiresCaip19PaymentAsset {
        /// Rejected payment-asset form descriptor (`PaymentAssetIdFormDescriptor::Digest`).
        payment_asset_form: PaymentAssetIdFormDescriptor,
    },
    /// `Q17g` pairwise device-sync envelope form was supplied for public chain archive pickup (`CD-04`).
    PairwiseEnvelopeFormDisallowedForArchive {
        /// Disallowed pairwise envelope form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
    },
    /// Claim-voucher principal form disagrees with `chain_forms.principal_form()` (`CD-06`).
    ClaimVoucherFormMismatch {
        /// Target settlement chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Principal form required by `chain_forms`.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Mismatched claim-voucher form descriptor.
        claim_voucher_form: ClaimVoucherFormDescriptor,
    },
    /// Sidecar commitment scheme is disallowed under `chain_forms` (`CD-06`).
    DisallowedCommitmentSchemeForChainForms {
        /// Target settlement chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed Merkle commitment scheme.
        commitment_scheme: CommitmentSchemeId,
    },
    /// `ClaimLineageMode::VoluntaryReplacement` omitted its required replacement delivery statement form.
    ReplacementStatementFormMissing,
    /// Non-replacement [`ClaimLineageMode`] carried an extraneous replacement delivery statement form.
    ReplacementStatementFormUnexpected {
        /// Non-replacement claim-lineage mode.
        lineage_mode: ClaimLineageMode,
        /// Unexpected statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
    },
    /// Replacement delivery statement credential form disagrees with `claimant_parameter_set_form`.
    ReplacementStatementCredentialMismatch {
        /// Claimant parameter-set form descriptor.
        claimant_parameter_set_form: ParameterSetFormDescriptor,
        /// Discrepant credential form projected from the replacement statement.
        statement_credential_form: CredentialForm,
    },
    /// `ClaimLineageMode::IssuanceSecretHandover` was requested from a non-`Asset` source parameter set (`CD-06`, `CD-08`).
    EscrowHandoverRequiresAssetScope {
        /// Source parameter-set form descriptor carrying the disallowed scope.
        source_parameter_set_form: ParameterSetFormDescriptor,
        /// Actual identity scope of `source_parameter_set_form`.
        actual_scope: IdentityScope,
    },
    /// `DeliveryStageFinalityMode::Compensable` omitted either its idempotent finalizer or compensation hook (`LC-05`, `LC-11`).
    CompensableFinalityRequiresFinalizerAndCompensation,
    /// `Terminal` or `Resumable` finality mode declared a finalizer or compensation hook.
    NonCompensableFinalityForbidsCompensationOrFinalizer {
        /// Non-compensable finality mode that forbids hooks.
        finality_mode: DeliveryStageFinalityMode,
    },
    /// `Terminal` or `Resumable` finality mode declared `MayFollowOwnEffect` post-effect refusal (`LC-05`, `LC-11`).
    PostEffectRefusalRequiresCompensableFinality {
        /// Non-compensable finality mode that forbids post-effect refusal.
        finality_mode: DeliveryStageFinalityMode,
    },
    /// Declared crash-repetition behavior contradicts `finality_mode`.
    IncompatibleCrashRepetitionForFinality {
        /// Declared finality mode.
        finality_mode: DeliveryStageFinalityMode,
        /// Incompatible crash-repetition behavior.
        crash_repetition: DeliveryStageCrashRepetitionBehavior,
    },
    /// Primary stage execution finality declaration used a child hook scope (`SagaCompensation` or `SagaFinalizer`).
    InvalidPrimaryExecutionScope {
        /// Disallowed child execution scope kind.
        scope_kind: ExecutionIdempotencyScopeKind,
    },
    /// Static member declaration accepted-form count was `0` or exceeded [`super::MAX_DECLARED_DELIVERY_FORMS`].
    AcceptedFormsCountOutOfBounds {
        /// Supplied accepted-form count.
        actual_count: usize,
        /// Inclusive upper bound (`MAX_DECLARED_DELIVERY_FORMS`).
        max_count: usize,
    },
    /// Per-operation input-slot, output-slot, or finality map keys disagreed with the operation kinds present in `accepted_forms`.
    OperationKindMapMismatch {
        /// Offending delivery-stage operation kind.
        operation_kind: DeliveryStageOperationKind,
    },
    /// Per-operation `accepted_input_slots` omitted a slot mandated by the declared forms.
    MissingRequiredInputSlot {
        /// Operation kind missing the input slot.
        operation_kind: DeliveryStageOperationKind,
        /// Missing mandatory input slot.
        slot: DeliveryStageInputSlot,
    },
    /// `ResaleTransfer` (`CD-02`) or `AssetScopeGrant` (`CD-05`) declared `DeliveryStageInputSlot::IssuanceSecret`.
    ForbiddenIssuanceSecretInputSlot {
        /// Reissue operation kind forbidding `IssuanceSecret`.
        operation_kind: DeliveryStageOperationKind,
    },
    /// Per-operation `emitted_output_slots` omitted a slot mandated by the declared forms.
    MissingRequiredOutputSlot {
        /// Operation kind missing the output slot.
        operation_kind: DeliveryStageOperationKind,
        /// Missing mandatory output slot.
        slot: DeliveryStageOutputSlot,
    },
    /// `slot_relations` omitted a cross-slot provenance or safety relation mandated by `accepted_forms`.
    MissingRequiredSlotRelation {
        /// Missing mandatory cross-slot relation.
        relation: DeliveryStageSlotRelation,
    },
    /// `output_inheritances` was empty.
    EmptyOutputInheritances,
    /// An output-inheritance entry named an undeclared relation or a `(source_input_slot, output_slot)` pair not coexisting in any declared operation.
    DanglingOutputInheritance {
        /// Offending output-inheritance descriptor.
        inheritance: DeliveryStageOutputInheritance,
    },
    /// `finality_by_operation` assigned a finality mode disallowed for `operation_kind`.
    DisallowedFinalityModeForOperation {
        /// Offending operation kind.
        operation_kind: DeliveryStageOperationKind,
        /// Disallowed finality mode.
        finality_mode: DeliveryStageFinalityMode,
    },
    /// `inner_family_roles` omitted an unconditional or form-mandated inner family role.
    MissingRequiredInnerFamilyRole {
        /// Missing mandatory inner family role.
        role: DeliveryStageInnerFamilyRole,
    },
    /// `admitted_release_forms` was empty.
    EmptyAdmittedReleaseForms,
    /// A classical `SuiteChainFormsIdentifier::Evm` form was declared without `ReleaseCompatibilitySetFormDescriptor::DualStage`.
    ClassicalFormRequiresDualStageRelease {
        /// Classical form requiring dual-stage release admission.
        form: DeliveryStageFormDescriptor,
    },
}
