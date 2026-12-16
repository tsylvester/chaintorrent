//! Public collaborator, suite-expectation, parameter, payload, return-alias, function-signature, and secret-free composition-refusal types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{CapsuleFormDescriptor, SidecarWrapSuiteIdentifier};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::EntitlementIdFormDescriptor;

use crate::declaration::{
    KemCollaboratorProfile, KemCollaboratorSet, KemDeclarationError, KemIdentifier,
    KemIdentityBindingForm, KemInputSlot, KemInputSlotForms, KemMemberDeclaration, KemOperation,
    KemOutputSlotForms, KemStagePlanParams,
};

/// Fieldless collaborator slot for [`super::accept_kem_forms`], preserving the four-slot standalone signature while calling zero process-boundary ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemAcceptanceDeps {}

/// Cross-family compatibility-suite expectations evaluated during pre-run DAG fold admission (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemSuiteExpectations {
    /// Expected compatibility-statement credential-KEM construction identifier.
    pub kem_construction: SuiteKemConstructionIdentifier,
    /// Expected compatibility-statement form descriptor.
    pub statement_form: CompatibilityStatementFormDescriptor,
    /// Expected algebraic collaborator bundle classification.
    pub collaborator_set: KemCollaboratorSet,
    /// Expected collaborator profile carrying pairing hash-to-scalar and `Fp12` target-group encoding identifiers on pairing-backed members.
    pub collaborator_profile: KemCollaboratorProfile,
    /// Expected compatibility-suite key-derivation function identifier.
    pub suite_kdf: SuiteKdfIdentifier,
    /// Expected header-sidecar key-wrapping suite identifier.
    pub sidecar_wrap_suite: SidecarWrapSuiteIdentifier,
    /// Expected settlement chain-forms profile identifier.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Optional delivery-proof verifier form (`Some` on full compatibility-statement and write-path delivery folds; `None` on read-only capsule and sidecar folds).
    pub verifier_form: Option<VerifierForm>,
}

/// Control parameters for [`super::accept_kem_forms`] holding the validated [`KemMemberDeclaration`] by value alongside [`KemStagePlanParams`] and optional [`KemSuiteExpectations`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemAcceptanceParams {
    /// Selected credential-KEM member declaration evaluated by value.
    pub declaration: KemMemberDeclaration,
    /// Candidate stage operation, identity scope, and optional delivery purpose.
    pub plan_params: KemStagePlanParams,
    /// Optional cross-family compatibility-suite expectations (`Some` during pre-run DAG fold admission; `None` during per-invocation receipt checks ahead of `decode_receipt`).
    pub suite_expectations: Option<KemSuiteExpectations>,
}

/// Input-descriptor payload for [`super::accept_kem_forms`] carrying per-operation [`KemInputSlotForms`] and optional outer [`SingleUseFormDescriptor`] metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemAcceptancePayload {
    /// Per-operation upstream input slot form descriptors.
    pub input_forms: KemInputSlotForms,
    /// Optional outer single-use wrapper form descriptor inspected ahead of receipt decode.
    pub single_use_input_form: Option<SingleUseFormDescriptor>,
}

/// Secret-free uniquely owned pre-run and pre-decode composition refusal surface for [`super::accept_kem_forms`].
///
/// # Examples
///
/// ```
/// // Covers: CD-08, IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-COMPOSITION-REFUSAL-SOURCE-DECLARATION, BRANCH-COMPOSITION-REFUSAL-SOURCE-NONE
/// // Contract: KemCompositionRefusal formats secret-free canonical snake-case spellings in Display, surfaces KemDeclarationError via Error::source on Declaration, and returns None from Error::source on self-originated variants.
/// // Arrange: one Declaration refusal wrapping UnsupportedIdentityScopeForMember and one self-originated HolderAssistedGrantUnderEntitlementScope refusal.
/// // Act: format both refusals with Display and inspect std::error::Error::source with reference downcasting.
/// // Assert: Display text carries canonical snake-case names without Debug PascalCase tokens, Declaration exposes &KemDeclarationError via source(), and HolderAssistedGrantUnderEntitlementScope returns None from source().
/// use std::error::Error;
/// use kem_port::acceptance::KemCompositionRefusal;
/// use kem_port::declaration::{
///     KemDeclarationError, KemIdentifier, KemOperation, KemSupportedScopes,
/// };
/// use protocol_products::credential_forms::{CredentialForm, IdentityScope};
/// use protocol_products::delivery_statements::DeliveryPurpose;
///
/// // Arrange
/// let inner = KemDeclarationError::UnsupportedIdentityScopeForMember {
///     identifier: KemIdentifier::C12MpCat5,
///     attempted_scope: IdentityScope::Entitlement,
///     supported_scopes: KemSupportedScopes::AssetOnly,
/// };
/// let wrapped = KemCompositionRefusal::Declaration(inner.clone());
/// let grant_refusal = KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope {
///     identifier: KemIdentifier::DualC12Bls12_381,
///     operation: KemOperation::Reissue,
///     identity_scope: IdentityScope::Entitlement,
///     credential_form: CredentialForm::AlternativeDDualEntitlement,
///     attempted_purpose: DeliveryPurpose::Grant,
///     required_grant_scope: IdentityScope::Asset,
/// };
///
/// // Act
/// let wrapped_text = wrapped.to_string();
/// let grant_text = grant_refusal.to_string();
/// let recovered_inner = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<KemDeclarationError>());
/// let grant_source = grant_refusal.source();
///
/// // Assert
/// assert!(wrapped_text.contains("c12_mp_cat5"));
/// assert!(wrapped_text.contains("entitlement_scope"));
/// assert!(!wrapped_text.contains("C12MpCat5"));
/// assert!(grant_text.contains("dual_c12_bls12_381"));
/// assert!(grant_text.contains("alternative_d_dual_entitlement"));
/// assert!(grant_text.contains("grant"));
/// assert!(grant_text.contains("asset_scope"));
/// assert!(!grant_text.contains("DualC12Bls12_381"));
/// assert_eq!(recovered_inner, Some(&inner));
/// assert!(grant_source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KemCompositionRefusal {
    /// Stage plan `(operation, delivery_purpose)` pairing is invalid.
    InvalidOperationDeliveryPurpose {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation.
        operation: KemOperation,
        /// Attempted optional delivery purpose rejected for `operation`.
        attempted_purpose: Option<DeliveryPurpose>,
    },
    /// Payload `input_forms` operation variant disagrees with `plan_params.operation`.
    OperationInputSlotsDisagreement {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Operation requested in `plan_params`.
        planned_operation: KemOperation,
        /// Operation carried by `payload.input_forms`.
        provided_slots_operation: KemOperation,
    },
    /// Member declaration or scope resolution refusal surfaced intact from [`crate::declaration`].
    Declaration(KemDeclarationError),
    /// Holder-assisted zero-price grant authorship refused under [`IdentityScope::Entitlement`] (`CD-08`).
    HolderAssistedGrantUnderEntitlementScope {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Reissue`).
        operation: KemOperation,
        /// Attempted identity scope (`IdentityScope::Entitlement`).
        identity_scope: IdentityScope,
        /// Resolved entitlement-scoped credential form.
        credential_form: CredentialForm,
        /// Attempted delivery purpose (`DeliveryPurpose::Grant`).
        attempted_purpose: DeliveryPurpose,
        /// Required identity scope for holder-assisted grant authorship (`IdentityScope::Asset`).
        required_grant_scope: IdentityScope,
    },
    /// Member `kem_construction` disagrees with [`KemSuiteExpectations::kem_construction`] (`IC-05`).
    SuiteKemConstructionMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Construction declared by `identifier`.
        declared_construction: SuiteKemConstructionIdentifier,
        /// Construction required by suite expectations.
        expected_construction: SuiteKemConstructionIdentifier,
    },
    /// Member `compatibility_statement_form` disagrees with [`KemSuiteExpectations::statement_form`] (`IC-05`).
    CompatibilityStatementFormMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Compatibility-statement form projected by `identifier`.
        declared_form: CompatibilityStatementFormDescriptor,
        /// Compatibility-statement form required by suite expectations.
        expected_form: CompatibilityStatementFormDescriptor,
    },
    /// Member `collaborator_set` disagrees with [`KemSuiteExpectations::collaborator_set`] (`IC-05`).
    CollaboratorSetMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Collaborator set declared by `identifier`.
        declared_collaborators: KemCollaboratorSet,
        /// Collaborator set required by suite expectations.
        expected_collaborators: KemCollaboratorSet,
    },
    /// Member `collaborator_profile` disagrees with [`KemSuiteExpectations::collaborator_profile`] (`IC-05`).
    CollaboratorProfileMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Collaborator profile declared by `identifier`.
        declared_profile: KemCollaboratorProfile,
        /// Collaborator profile required by suite expectations.
        expected_profile: KemCollaboratorProfile,
    },
    /// Suite KDF violates the member's algebraic capability security bounds (`IC-05`).
    UnsupportedSuiteKdf {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Algebraic capability choice realized by `identifier`.
        capability_choice: AlgebraicCapabilityChoice,
        /// Rejected suite KDF identifier.
        suite_kdf: SuiteKdfIdentifier,
    },
    /// Header-sidecar key-wrapping suite is incompatible with the resolved [`CredentialForm`] (`IC-05`).
    UnsupportedSidecarWrapSuite {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Resolved credential form.
        credential_form: CredentialForm,
        /// Rejected sidecar key-wrapping suite identifier.
        sidecar_wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Settlement chain-forms profile is incompatible with the member's algebraic capability (`IC-05`).
    UnsupportedChainForms {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Algebraic capability choice realized by `identifier`.
        capability_choice: AlgebraicCapabilityChoice,
        /// Rejected settlement chain-forms identifier.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Delivery-proof verifier form disagrees with the resolved [`CredentialForm`] (`IC-05`).
    UnsupportedVerifierForm {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Resolved credential form.
        credential_form: CredentialForm,
        /// Rejected delivery-proof verifier form.
        verifier_form: VerifierForm,
    },
    /// Public parameter-set input slot descriptor disagrees with the member's resolved [`CredentialForm`].
    ParameterSetSlotFormMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation.
        operation: KemOperation,
        /// Rejecting input slot (`KemInputSlot::ParameterSet`).
        slot: KemInputSlot,
        /// Expected parameter-set form descriptor.
        expected_form: ParameterSetFormDescriptor,
        /// Actual parameter-set form descriptor supplied on `slot`.
        actual_form: ParameterSetFormDescriptor,
    },
    /// Issuance-secret input slot descriptor disagrees with the member's resolved [`CredentialForm`].
    IssuanceSecretSlotFormMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue`).
        operation: KemOperation,
        /// Rejecting input slot (`KemInputSlot::IssuanceSecret`).
        slot: KemInputSlot,
        /// Expected issuance-secret form descriptor.
        expected_form: IssuanceSecretFormDescriptor,
        /// Actual issuance-secret form descriptor supplied on `slot`.
        actual_form: IssuanceSecretFormDescriptor,
    },
    /// Credential input slot descriptor disagrees with the member's resolved [`CredentialForm`].
    CredentialSlotFormMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Reissue` or `Decapsulate`).
        operation: KemOperation,
        /// Rejecting input slot (`SourceCredential` or `Credential`).
        slot: KemInputSlot,
        /// Expected credential product form descriptor.
        expected_form: CredentialProductFormDescriptor,
        /// Actual credential product form descriptor supplied on `slot`.
        actual_form: CredentialProductFormDescriptor,
    },
    /// Capsule input slot descriptor disagrees with the member's resolved [`CredentialForm`].
    CapsuleSlotFormMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Decapsulate`).
        operation: KemOperation,
        /// Rejecting input slot (`KemInputSlot::Capsule`).
        slot: KemInputSlot,
        /// Expected capsule form descriptor.
        expected_form: CapsuleFormDescriptor,
        /// Actual capsule form descriptor supplied on `slot`.
        actual_form: CapsuleFormDescriptor,
    },
    /// `Reissue` source single-use scope disagrees with `plan_params.identity_scope`.
    SourceSingleUseScopeMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Reissue`).
        operation: KemOperation,
        /// Rejecting input slot (`KemInputSlot::SourceCredential`).
        slot: KemInputSlot,
        /// Expected single-use scope projected from `plan_params.identity_scope`.
        expected_scope: SingleUseScope,
        /// Actual source single-use scope supplied on `Reissue`.
        actual_scope: SingleUseScope,
    },
    /// Identity-binding scope disagrees with `plan_params.identity_scope`.
    IdentityBindingScopeMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue`, `Reissue`, or `Decapsulate`).
        operation: KemOperation,
        /// Rejecting input slot (`KemInputSlot::IdentityBinding`).
        slot: KemInputSlot,
        /// Expected identity scope from `plan_params`.
        expected_scope: IdentityScope,
        /// Actual identity scope projected by `identity_binding`.
        actual_scope: IdentityScope,
    },
    /// Identity-binding entitlement token width is incompatible with the member's [`AlgebraicCapabilityChoice`].
    IdentityBindingCapabilityMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue`, `Reissue`, or `Decapsulate`).
        operation: KemOperation,
        /// Rejecting input slot (`KemInputSlot::IdentityBinding`).
        slot: KemInputSlot,
        /// Algebraic capability choice realized by `identifier`.
        capability_choice: AlgebraicCapabilityChoice,
        /// Incompatible identity-binding form descriptor.
        identity_binding: KemIdentityBindingForm,
    },
    /// Entitlement-token identifier width disagrees with the suite's [`SuiteChainFormsIdentifier`].
    EntitlementIdChainFormsMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue`, `Reissue`, or `Decapsulate`).
        operation: KemOperation,
        /// Rejecting input slot (`KemInputSlot::IdentityBinding`).
        slot: KemInputSlot,
        /// Suite settlement chain-forms profile identifier.
        chain_forms: SuiteChainFormsIdentifier,
        /// Entitlement identifier width required by `chain_forms`.
        expected_form: EntitlementIdFormDescriptor,
        /// Entitlement identifier width supplied on `identity_binding`.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// Outer single-use wrapper metadata was supplied to an operation that consumes zero single-use inputs.
    UnexpectedSingleUseInputForOperation {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Non-single-use-consuming `kem-port` operation (`Setup`, `Encapsulate`, or `Decapsulate`).
        operation: KemOperation,
        /// Spurious outer single-use wrapper form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Outer single-use wrapper carries a non-secret payload kind on a secret-consuming operation.
    SingleUseInputPayloadKindMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue` or `Reissue`).
        operation: KemOperation,
        /// Consuming single-use input slot (`IssuanceSecret` or `SourceCredential`).
        slot: KemInputSlot,
        /// Expected single-use payload kind (`SingleUsePayloadKind::Secret`).
        expected_kind: SingleUsePayloadKind,
        /// Actual single-use payload kind carried by the outer wrapper.
        actual_kind: SingleUsePayloadKind,
    },
    /// Outer single-use wrapper scope disagrees with `plan_params.identity_scope`.
    SingleUseInputScopeMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue` or `Reissue`).
        operation: KemOperation,
        /// Consuming single-use input slot (`IssuanceSecret` or `SourceCredential`).
        slot: KemInputSlot,
        /// Expected single-use scope projected from `plan_params.identity_scope`.
        expected_scope: SingleUseScope,
        /// Actual single-use scope carried by the outer wrapper.
        actual_scope: SingleUseScope,
    },
    /// Outer single-use wrapper secret material kind or custody class disagrees with the consuming slot.
    SingleUseInputSecretMaterialMismatch {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue` or `Reissue`).
        operation: KemOperation,
        /// Consuming single-use input slot (`IssuanceSecret` or `SourceCredential`).
        slot: KemInputSlot,
        /// Expected secret material kind for `slot`.
        expected_material: SecretMaterialKind,
        /// Expected secret custody class for `slot`.
        expected_custody: SecretCustodyClass,
        /// Actual secret material kind carried by the outer wrapper.
        actual_material: SecretMaterialKind,
        /// Actual secret custody class carried by the outer wrapper.
        actual_custody: SecretCustodyClass,
    },
    /// Outer single-use wrapper `declared_byte_length` lies outside the slot's versioned encoded byte bounds.
    SingleUseInputByteLengthOutOfBounds {
        /// Selected credential-KEM member identifier.
        identifier: KemIdentifier,
        /// Selected `kem-port` operation (`Issue` or `Reissue`).
        operation: KemOperation,
        /// Consuming single-use input slot (`IssuanceSecret` or `SourceCredential`).
        slot: KemInputSlot,
        /// Inclusive minimum encoded byte length (`MIN_SECRET_BYTE_LENGTH`).
        min_bytes: usize,
        /// Inclusive maximum versioned encoded byte length for `(operation, credential_form)`.
        max_bytes: usize,
        /// Actual `declared_byte_length` carried by the outer wrapper.
        actual_bytes: usize,
    },
}

/// Direct two-arm acceptance return type for [`super::accept_kem_forms`] with zero per-function return wrapper.
pub type KemAcceptanceReturn = Result<KemOutputSlotForms, KemCompositionRefusal>;

/// Standalone four-slot family acceptance function signature for [`super::accept_kem_forms`].
pub type KemAcceptanceFn =
    fn(&KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload) -> KemAcceptanceReturn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SingleUseSlotExpectation {
    pub(super) slot: KemInputSlot,
    pub(super) expected_material: SecretMaterialKind,
    pub(super) expected_custody: SecretCustodyClass,
    pub(super) max_encoded_bytes: usize,
}

pub(super) type InternalUnitReturn = Result<(), KemCompositionRefusal>;
pub(super) type InternalSingleUseSlotReturn =
    Result<SingleUseSlotExpectation, KemCompositionRefusal>;
