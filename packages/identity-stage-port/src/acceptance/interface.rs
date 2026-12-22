//! Public acceptance parameter struct, direct return and function-pointer aliases, and secret-free composition-refusal surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
    IdentityStageCrossSlotRelation, IdentityStageDeclarationError, IdentityStageFinalityMode,
    IdentityStageInnerFamilySelection, IdentityStageInputFormBundle, IdentityStageInputSlot,
    IdentityStageMemberDeclaration, IdentityStageOperationKind, IdentityStageOutputFormBundle,
    IdentityStagePlanParameters, IdentitySubmissionMode,
};

/// Borrowed static declaration and plan parameters paired with pre-decode input form descriptors for `identity-stage-port` composition acceptance (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityStageAcceptanceParams<'a> {
    /// Static member declaration whose accepted sets, inner families, cross-slot relations, and finality rules govern admission.
    pub declaration: &'a IdentityStageMemberDeclaration,
    /// Validated stage plan parameters fixing chain forms, signing origin, acting role, custody requirements, and operation policy.
    pub plan_params: &'a IdentityStagePlanParameters,
    /// Declared upstream or receipt-observed pre-decode input slot form descriptors carrying zero runtime payload bytes.
    pub input_forms: IdentityStageInputFormBundle,
}

/// Direct two-arm return alias for `identity-stage-port` composition acceptance with zero per-function return wrapper.
pub type IdentityStageAcceptanceReturn =
    Result<IdentityStageOutputFormBundle, IdentityStageCompositionRefusal>;

/// Pure function-pointer signature alias for [`super::admit_identity_stage_composition`].
pub type AdmitIdentityStageCompositionFn =
    for<'a> fn(IdentityStageAcceptanceParams<'a>) -> IdentityStageAcceptanceReturn;

pub(super) type InternalAcceptanceCheckReturn = Result<(), IdentityStageCompositionRefusal>;

/// Distinct pre-run composition refusal for [`super`], uniquely owned, secret-free, and carrying zero `Arc`/`Rc` handles or raw secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStageCompositionRefusal {
    /// Input form bundle selected a different [`IdentityStageOperationKind`] arm than `plan_params`.
    OperationInputFormMismatch {
        /// Planned [`IdentityStageOperationKind`] from `plan_params`.
        plan_operation: IdentityStageOperationKind,
        /// Actual [`IdentityStageOperationKind`] carried by `input_forms`.
        input_operation: IdentityStageOperationKind,
    },
    /// Operation is absent from `declaration.accepted_operations()` or lacks a side-effect declaration.
    OperationNotAccepted {
        /// Unadmitted [`IdentityStageOperationKind`].
        operation: IdentityStageOperationKind,
    },
    /// Chain-forms profile is absent from `declaration.accepted_chain_forms()`.
    ChainFormsNotAccepted {
        /// Unadmitted [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Signing origin is absent from `declaration.accepted_signing_origins()`.
    SigningOriginNotAccepted {
        /// Unadmitted [`IdentitySigningOrigin`].
        signing_origin: IdentitySigningOrigin,
    },
    /// Acting or target device role is absent from `declaration.accepted_device_roles()`.
    DeviceRoleNotAccepted {
        /// Unadmitted [`IdentityDeviceRole`].
        role: IdentityDeviceRole,
    },
    /// Stage plan omitted a mandatory `IW-02` custody capability for `(operation, signing_origin, operation_params)`.
    RequiredCustodyCapabilityOmitted {
        /// Operation missing the mandatory custody capability.
        operation: IdentityStageOperationKind,
        /// Earliest missing [`IdentityCustodyCapability`] in canonical `Ord` order.
        capability: IdentityCustodyCapability,
    },
    /// Stage plan required a custody capability absent from `declaration.accepted_custody_capabilities()`.
    CustodyCapabilityNotAccepted {
        /// Earliest unaccepted [`IdentityCustodyCapability`] in canonical `Ord` order.
        capability: IdentityCustodyCapability,
    },
    /// State-mutating identity-stage operation was declared non-irreversible (`IC-05`, `IW-02`, `IW-03`, `EC-04`, `LC-13`).
    IrreversibleSideEffectRequired {
        /// State-mutating [`IdentityStageOperationKind`] lacking irreversible side-effect custody.
        operation: IdentityStageOperationKind,
    },
    /// `UpgradeCustodyInPlace` was declared with non-`Compensable` finality (`IW-02`, `IW-04`).
    CompensableFinalityRequired {
        /// Operation requiring `Compensable` finality (`UpgradeCustodyInPlace`).
        operation: IdentityStageOperationKind,
        /// Non-compensable [`IdentityStageFinalityMode`] declared by the member.
        actual_finality_mode: IdentityStageFinalityMode,
    },
    /// Member declared `MayRepeatAfterCrash` without explicit `admit_crash_repetition` in plan parameters (`IC-05`).
    CrashRepetitionNotAdmitted {
        /// Operation whose crash-repetition posture was not admitted by plan parameters.
        operation: IdentityStageOperationKind,
    },
    /// Member declaration omitted a mandatory inner collaborator family for `(operation, signing_origin, side_effect)`.
    MissingInnerFamilySelection {
        /// Operation requiring `inner_family`.
        operation: IdentityStageOperationKind,
        /// Earliest missing [`IdentityStageInnerFamilySelection`] in canonical `Ord` order.
        inner_family: IdentityStageInnerFamilySelection,
    },
    /// Member declaration omitted a mandatory cross-slot invariant relation for `operation`.
    MissingCrossSlotRelation {
        /// Operation requiring `relation`.
        operation: IdentityStageOperationKind,
        /// Earliest missing [`IdentityStageCrossSlotRelation`] in canonical `Ord` order.
        relation: IdentityStageCrossSlotRelation,
    },
    /// Intent-bearing operation requested a submission mode absent from `declaration.accepted_submission_modes()`.
    SubmissionModeNotAccepted {
        /// Unadmitted [`IdentitySubmissionMode`].
        submission_mode: IdentitySubmissionMode,
    },
    /// Principal slot descriptor disagreed with `plan_params.expected_principal_form()`.
    PrincipalFormMismatch {
        /// Offending principal input slot (`Principal` or `SuccessorPrincipal`).
        slot: IdentityStageInputSlot,
        /// Expected [`PrincipalIdFormDescriptor`] projected from `chain_forms`.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] presented on `slot`.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Signed-intent slot descriptor disagreed with `plan_params.expected_signed_intent_form()`.
    SignedIntentFormMismatch {
        /// Expected [`SignedIntentFormDescriptor`] projected from `chain_forms`.
        expected_form: SignedIntentFormDescriptor,
        /// Actual [`SignedIntentFormDescriptor`] presented on `SignedIntent`.
        actual_form: SignedIntentFormDescriptor,
    },
    /// Signed-intent slot descriptor is absent from `declaration.accepted_intent_forms()`.
    SignedIntentFormNotAccepted {
        /// Unadmitted [`SignedIntentFormDescriptor`].
        form: SignedIntentFormDescriptor,
    },
    /// Handshake key-commitment slot disagreed with `bind_params.handshake_form`.
    HandshakeFormMismatch {
        /// Offending handshake slot (`IdentityStageInputSlot::HandshakeKeyCommitment`).
        slot: IdentityStageInputSlot,
        /// Planned [`HandshakeKeyCommitmentFormDescriptor`].
        expected_form: HandshakeKeyCommitmentFormDescriptor,
        /// Actual [`HandshakeKeyCommitmentFormDescriptor`] presented on `slot`.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// `ChainPq` device mutation or revoked-device purge received a non-`PostQuantumOrHybridHandshake` device key-commitment form (`IW-05`, `EC-04`, `LC-13`, `X33`).
    HandshakeFormDisallowedForChainForms {
        /// Offending device commitment slot (`IdentityStageInputSlot::DeviceKeyCommitment`).
        slot: IdentityStageInputSlot,
        /// Selected [`SuiteChainFormsIdentifier`] disallowing `form`.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed [`HandshakeKeyCommitmentFormDescriptor`].
        form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Device key-commitment form does not admit the planned `target_device_scheme` (`LC-13`, `X33`).
    DeviceKeyFormDisallowsTargetScheme {
        /// Presented [`HandshakeKeyCommitmentFormDescriptor`].
        form: HandshakeKeyCommitmentFormDescriptor,
        /// Planned target device [`SignatureSchemeId`] disallowed by `form`.
        target_scheme: SignatureSchemeId,
    },
    /// Handshake or device key-commitment slot form is absent from `declaration.accepted_handshake_forms()`.
    HandshakeFormNotAccepted {
        /// Offending slot (`HandshakeKeyCommitment` or `DeviceKeyCommitment`).
        slot: IdentityStageInputSlot,
        /// Unadmitted [`HandshakeKeyCommitmentFormDescriptor`].
        form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// `ML-DSA-87` post-quantum anchor slot disagreed with the operation's required form (`IW-03`, `IW-06`, `X33`).
    PqKeyCommitmentFormMismatch {
        /// Expected [`PqKeyCommitmentFormDescriptor`].
        expected_form: PqKeyCommitmentFormDescriptor,
        /// Actual [`PqKeyCommitmentFormDescriptor`] presented on receipt or fold.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Post-quantum anchor form is absent from `declaration.accepted_pq_commitment_forms()`.
    PqKeyCommitmentFormNotAccepted {
        /// Unadmitted [`PqKeyCommitmentFormDescriptor`].
        form: PqKeyCommitmentFormDescriptor,
    },
    /// DID document anchor slot disagreed with `bind_params.did_anchor_form` (`IW-03`).
    DidDocumentAnchorFormMismatch {
        /// Planned [`DidDocumentAnchorFormDescriptor`].
        expected_form: DidDocumentAnchorFormDescriptor,
        /// Actual [`DidDocumentAnchorFormDescriptor`] presented on `DidDocumentAnchor`.
        actual_form: DidDocumentAnchorFormDescriptor,
    },
    /// DID document anchor form is absent from `declaration.accepted_did_anchor_forms()`.
    DidDocumentAnchorFormNotAccepted {
        /// Unadmitted [`DidDocumentAnchorFormDescriptor`].
        form: DidDocumentAnchorFormDescriptor,
    },
    /// Envelope public-key slot disagreed with the planned recipient or pairwise envelope algebra (`IW-01`, `IW-03`, `IW-05`).
    EnvelopePublicKeyFormMismatch {
        /// Expected [`EnvelopePublicKeyFormDescriptor`] derived from the planned algebra.
        expected_form: EnvelopePublicKeyFormDescriptor,
        /// Actual [`EnvelopePublicKeyFormDescriptor`] presented on `EnvelopePublicKey`.
        actual_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Recipient or pairwise envelope public-key form is absent from the member declaration's corresponding accepted set.
    EnvelopePublicKeyFormNotAccepted {
        /// Unadmitted [`EnvelopePublicKeyFormDescriptor`].
        form: EnvelopePublicKeyFormDescriptor,
    },
    /// Proof-of-possession statement slot disagreed with the planned recipient or pairwise envelope algebra (`IW-03`, `IW-05`).
    PopStatementFormMismatch {
        /// Expected [`PopStatementFormDescriptor`] derived from the planned algebra.
        expected_form: PopStatementFormDescriptor,
        /// Actual [`PopStatementFormDescriptor`] presented on `PopStatement`.
        actual_form: PopStatementFormDescriptor,
    },
    /// Proof-of-possession statement form is absent from the member declaration's corresponding accepted set.
    PopStatementFormNotAccepted {
        /// Unadmitted [`PopStatementFormDescriptor`].
        form: PopStatementFormDescriptor,
    },
    /// Compatibility statement slot disagreed with `reg_params.credential_form.capability_choice()` (`IC-05`, `IW-01`, `IW-03`).
    CompatibilityStatementFormMismatch {
        /// Expected [`CompatibilityStatementFormDescriptor`] derived from `credential_form`.
        expected_form: CompatibilityStatementFormDescriptor,
        /// Actual [`CompatibilityStatementFormDescriptor`] presented on `CompatibilityStatement`.
        actual_form: CompatibilityStatementFormDescriptor,
    },
    /// `Q17g` recipient envelope secret slot disagreed with `pairing_params.recipient_envelope_algebra` (`IW-04`, `IW-05`).
    RecipientEnvelopeSecretFormMismatch {
        /// Expected [`EnvelopeSecretKeyFormDescriptor`] derived from `recipient_envelope_algebra`.
        expected_form: EnvelopeSecretKeyFormDescriptor,
        /// Actual [`EnvelopeSecretKeyFormDescriptor`] presented on `RecipientEnvelopeSecret`.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// `Q17g` pairwise wrap-coins slot disagreed with `pairing_params.pairwise_algebra` (`IW-05`, `X33`).
    PairwiseWrapCoinsFormMismatch {
        /// Expected hedged pairwise [`WrapCoinsFormDescriptor`].
        expected_form: WrapCoinsFormDescriptor,
        /// Actual [`WrapCoinsFormDescriptor`] presented on `PairwiseWrapCoins`.
        actual_form: WrapCoinsFormDescriptor,
    },
    /// `Q17g` pairwise wrap-coins form is absent from `declaration.accepted_pairwise_wrap_coins_forms()`.
    PairwiseWrapCoinsFormNotAccepted {
        /// Unadmitted [`WrapCoinsFormDescriptor`].
        form: WrapCoinsFormDescriptor,
    },
    /// `Q17g` presence-confirmation slot was not a bounded `PublicUnscoped` `PresenceConfirmationNonce` form (`IW-05`).
    PresenceConfirmationFormInvalid {
        /// Invalid [`SingleUseFormDescriptor`] presented on `PresenceConfirmation`.
        actual_form: SingleUseFormDescriptor,
    },
    /// Revocation state-view settlement tier fell below `purge_params.minimum_revocation_tier` (`EC-04`).
    RevocationStateViewTierInsufficient {
        /// Minimum required [`SettlementTierIdentifier`].
        minimum_tier: SettlementTierIdentifier,
        /// Insufficient observed [`SettlementTierIdentifier`].
        actual_tier: SettlementTierIdentifier,
    },
    /// `MemoryOnly` secret material kind was supplied to `UpgradeCustodyInPlace` (`IW-04`).
    MemoryOnlySecretForbiddenInCustodyUpgrade {
        /// Disallowed `MemoryOnly` [`SecretMaterialKind`].
        material_kind: SecretMaterialKind,
    },
    /// `CustodyProtected` secret material kind was omitted from `upgrade_params.protected_secret_kinds` (`IW-02`, `IW-04`).
    CustodySecretKindNotDeclaredForUpgrade {
        /// Undeclared [`SecretMaterialKind`].
        material_kind: SecretMaterialKind,
    },
    /// Upstream error surfaced intact from [`crate::declaration::IdentityStageOutputFormBundle::try_new`].
    Declaration(IdentityStageDeclarationError),
}
