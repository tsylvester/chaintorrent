//! Unit tests covering `std::error::Error::source` chaining (`Declaration` downcasting vs `None` across all twenty-four self-originated variants) and `Send + Sync + 'static` thread-safety bounds on `KemCompositionRefusal`.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{CapsuleFormDescriptor, SidecarWrapSuiteIdentifier};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
    ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
};

use crate::declaration::{
    KemCollaboratorProfile, KemCollaboratorSet, KemDeclarationError, KemIdentifier,
    KemIdentityBindingForm, KemInputSlot, KemOperation, KemSupportedScopes,
};

use super::interface::KemCompositionRefusal;

/// Covers: CD-08, IC-05, BRANCH-COMPOSITION-REFUSAL-SOURCE-DECLARATION, BRANCH-COMPOSITION-REFUSAL-SOURCE-NONE
/// Contract: KemCompositionRefusal satisfies Send + Sync + 'static, exposes Some(&KemDeclarationError) via std::error::Error::source on Declaration, and returns None from Error::source across all twenty-four self-originated variants.
/// Arrange: one KemCompositionRefusal::Declaration wrapping UnsupportedIdentityScopeForMember and an inline array of all twenty-four self-originated KemCompositionRefusal variants.
/// Act: verify Send + Sync + 'static bounds, downcast Declaration.source() to &KemDeclarationError, and inspect source() across all twenty-four self-originated variants.
/// Assert: Declaration.source() downcasts by reference to Some(&inner_decl) and all twenty-four self-originated variants return None from source().
#[test]
fn kem_composition_refusal_error_source_exposes_declaration_error_and_none_for_self_originated_variants()
 {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<KemCompositionRefusal>();
    let inner_decl = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: KemIdentifier::DualC12Bls12_381,
        attempted_scope: IdentityScope::Asset,
        supported_scopes: KemSupportedScopes::EntitlementOnly,
    };
    let wrapped = KemCompositionRefusal::Declaration(inner_decl.clone());
    let self_originated: [(&str, KemCompositionRefusal); 24] = [
        (
            "invalid_operation_delivery_purpose",
            KemCompositionRefusal::InvalidOperationDeliveryPurpose {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Setup,
                attempted_purpose: Some(DeliveryPurpose::Mint),
            },
        ),
        (
            "operation_input_slots_disagreement",
            KemCompositionRefusal::OperationInputSlotsDisagreement {
                identifier: KemIdentifier::C12MpCat5,
                planned_operation: KemOperation::Setup,
                provided_slots_operation: KemOperation::Issue,
            },
        ),
        (
            "holder_assisted_grant_under_entitlement_scope",
            KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope {
                identifier: KemIdentifier::DualC12Bls12_381,
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                attempted_purpose: DeliveryPurpose::Grant,
                required_grant_scope: IdentityScope::Asset,
            },
        ),
        (
            "suite_kem_construction_mismatch",
            KemCompositionRefusal::SuiteKemConstructionMismatch {
                identifier: KemIdentifier::C12MpCat5,
                declared_construction: SuiteKemConstructionIdentifier::C12Mp,
                expected_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
            },
        ),
        (
            "compatibility_statement_form_mismatch",
            KemCompositionRefusal::CompatibilityStatementFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                declared_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                expected_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            },
        ),
        (
            "collaborator_set_mismatch",
            KemCompositionRefusal::CollaboratorSetMismatch {
                identifier: KemIdentifier::C12MpCat5,
                declared_collaborators: KemCollaboratorSet::LatticeXof,
                expected_collaborators: KemCollaboratorSet::PairingAndHashToScalar,
            },
        ),
        (
            "collaborator_profile_mismatch",
            KemCompositionRefusal::CollaboratorProfileMismatch {
                identifier: KemIdentifier::C12MpCat5,
                declared_profile: KemCollaboratorProfile::LatticeXofOnly,
                expected_profile: KemCollaboratorProfile::ClassicalPairing {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                },
            },
        ),
        (
            "unsupported_suite_kdf",
            KemCompositionRefusal::UnsupportedSuiteKdf {
                identifier: KemIdentifier::C12MpCat5,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
        ),
        (
            "unsupported_sidecar_wrap_suite",
            KemCompositionRefusal::UnsupportedSidecarWrapSuite {
                identifier: KemIdentifier::C12MpCat5,
                credential_form: CredentialForm::C12MpCat5Asset,
                sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
        ),
        (
            "unsupported_chain_forms",
            KemCompositionRefusal::UnsupportedChainForms {
                identifier: KemIdentifier::Bb1Bls12_381Arkworks,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
        ),
        (
            "unsupported_verifier_form",
            KemCompositionRefusal::UnsupportedVerifierForm {
                identifier: KemIdentifier::C12MpCat5,
                credential_form: CredentialForm::C12MpCat5Asset,
                verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
        ),
        (
            "parameter_set_slot_form_mismatch",
            KemCompositionRefusal::ParameterSetSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::ParameterSet,
                expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                actual_form: ParameterSetFormDescriptor::C12MpCat3Asset,
            },
        ),
        (
            "issuance_secret_slot_form_mismatch",
            KemCompositionRefusal::IssuanceSecretSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                expected_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                actual_form: IssuanceSecretFormDescriptor::C12MpCat3Asset,
            },
        ),
        (
            "credential_slot_form_mismatch",
            KemCompositionRefusal::CredentialSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Reissue,
                slot: KemInputSlot::SourceCredential,
                expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                actual_form: CredentialProductFormDescriptor::C12MpCat3Asset,
            },
        ),
        (
            "capsule_slot_form_mismatch",
            KemCompositionRefusal::CapsuleSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Decapsulate,
                slot: KemInputSlot::Capsule,
                expected_form: CapsuleFormDescriptor::C12MpCat5Asset,
                actual_form: CapsuleFormDescriptor::C12MpCat3Asset,
            },
        ),
        (
            "source_single_use_scope_mismatch",
            KemCompositionRefusal::SourceSingleUseScopeMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Reissue,
                slot: KemInputSlot::SourceCredential,
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::Unscoped,
            },
        ),
        (
            "identity_binding_scope_mismatch",
            KemCompositionRefusal::IdentityBindingScopeMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IdentityBinding,
                expected_scope: IdentityScope::Asset,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "identity_binding_capability_mismatch",
            KemCompositionRefusal::IdentityBindingCapabilityMismatch {
                identifier: KemIdentifier::Bb1Bls12_381Arkworks,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IdentityBinding,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
                identity_binding: KemIdentityBindingForm::EntitlementToken {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                },
            },
        ),
        (
            "entitlement_id_chain_forms_mismatch",
            KemCompositionRefusal::EntitlementIdChainFormsMismatch {
                identifier: KemIdentifier::DualC12Bls12_381,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IdentityBinding,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                expected_form: EntitlementIdFormDescriptor::EvmUint256,
                actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "unexpected_single_use_input_for_operation",
            KemCompositionRefusal::UnexpectedSingleUseInputForOperation {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Setup,
                actual_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: 32,
                    },
                },
            },
        ),
        (
            "single_use_input_payload_kind_mismatch",
            KemCompositionRefusal::SingleUseInputPayloadKindMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                expected_kind: SingleUsePayloadKind::Secret,
                actual_kind: SingleUsePayloadKind::Public,
            },
        ),
        (
            "single_use_input_scope_mismatch",
            KemCompositionRefusal::SingleUseInputScopeMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::Unscoped,
            },
        ),
        (
            "single_use_input_secret_material_mismatch",
            KemCompositionRefusal::SingleUseInputSecretMaterialMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                expected_material: SecretMaterialKind::IssuanceSecret,
                expected_custody: SecretCustodyClass::CustodyProtected,
                actual_material: SecretMaterialKind::DecryptedCredential,
                actual_custody: SecretCustodyClass::MemoryOnly,
            },
        ),
        (
            "single_use_input_byte_length_out_of_bounds",
            KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
                actual_bytes: 0,
            },
        ),
    ];

    // Act
    let recovered = wrapped
        .source()
        .and_then(|src| src.downcast_ref::<KemDeclarationError>());
    let self_originated_sources = self_originated
        .each_ref()
        .map(|(variant_name, refusal)| (*variant_name, refusal.source()));

    // Assert
    assert_eq!(recovered, Some(&inner_decl));
    for (variant_name, source) in self_originated_sources {
        assert!(source.is_none(), "variant {variant_name}");
    }
} // kem_composition_refusal_error_source_exposes_declaration_error_and_none_for_self_originated_variants
