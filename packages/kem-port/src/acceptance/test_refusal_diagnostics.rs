//! Unit tests covering secret-free `std::fmt::Display` canonical identifier rendering on `KemCompositionRefusal`.

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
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

/// Covers: CD-08, IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: every closed variant of KemCompositionRefusal formats a deterministic secret-free diagnostic message from canonical identifier spellings (name()), non-secret byte bounds, and upstream KemDeclarationError text without using Debug PascalCase identifier tokens.
/// Arrange: inline table covering all twenty-five closed KemCompositionRefusal variants (including Declaration, Some/None attempted_purpose, all three KemCollaboratorProfile variants, Asset/Entitlement identity bindings, and PublicUnscoped/AssetScoped single-use descriptors).
/// Act: format every variant through std::fmt::Display.
/// Assert: every formatted message is non-empty, contains each expected canonical snake-case identifier spelling or decimal byte bound, and omits PascalCase Debug variant tokens.
#[test]
fn kem_composition_refusal_display_renders_canonical_spellings_without_debug_or_secrets() {
    // Arrange
    let inner_decl = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: KemIdentifier::C12MpCat5,
        attempted_scope: IdentityScope::Entitlement,
        supported_scopes: KemSupportedScopes::AssetOnly,
    };
    let cases: [(&str, KemCompositionRefusal, &[&str]); 28] = [
        (
            "declaration_wrapped",
            KemCompositionRefusal::Declaration(inner_decl),
            &["c12_mp_cat5", "asset_only", "entitlement_scope"],
        ),
        (
            "invalid_purpose_some",
            KemCompositionRefusal::InvalidOperationDeliveryPurpose {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Setup,
                attempted_purpose: Some(DeliveryPurpose::Mint),
            },
            &["c12_mp_cat5", "setup", "mint"],
        ),
        (
            "invalid_purpose_none",
            KemCompositionRefusal::InvalidOperationDeliveryPurpose {
                identifier: KemIdentifier::C12MpCat3,
                operation: KemOperation::Issue,
                attempted_purpose: None,
            },
            &["c12_mp_cat3", "issue", "none"],
        ),
        (
            "operation_slots_disagreement",
            KemCompositionRefusal::OperationInputSlotsDisagreement {
                identifier: KemIdentifier::C12MpCat5,
                planned_operation: KemOperation::Issue,
                provided_slots_operation: KemOperation::Encapsulate,
            },
            &["c12_mp_cat5", "issue", "encapsulate"],
        ),
        (
            "holder_grant_entitlement",
            KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope {
                identifier: KemIdentifier::DualC12Bls12_381,
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                attempted_purpose: DeliveryPurpose::Grant,
                required_grant_scope: IdentityScope::Asset,
            },
            &[
                "dual_c12_bls12_381",
                "reissue",
                "entitlement_scope",
                "alternative_d_dual_entitlement",
                "grant",
                "asset_scope",
            ],
        ),
        (
            "suite_kem_construction_mismatch",
            KemCompositionRefusal::SuiteKemConstructionMismatch {
                identifier: KemIdentifier::C12MpCat5,
                declared_construction: SuiteKemConstructionIdentifier::C12Mp,
                expected_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
            },
            &["c12_mp_cat5", "c12_mp", "bb1_depth_one"],
        ),
        (
            "compatibility_statement_form_mismatch",
            KemCompositionRefusal::CompatibilityStatementFormMismatch {
                identifier: KemIdentifier::DualC12Bls12_381,
                declared_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
            &[
                "dual_c12_bls12_381",
                "compatibility_statement_hybrid_dual_combiner",
                "compatibility_statement_pure_pq_lattice",
            ],
        ),
        (
            "collaborator_set_mismatch",
            KemCompositionRefusal::CollaboratorSetMismatch {
                identifier: KemIdentifier::C12MpCat5,
                declared_collaborators: KemCollaboratorSet::LatticeXof,
                expected_collaborators: KemCollaboratorSet::DualLatticeAndPairing,
            },
            &["c12_mp_cat5", "lattice_xof", "dual_lattice_and_pairing"],
        ),
        (
            "collaborator_profile_mismatch",
            KemCompositionRefusal::CollaboratorProfileMismatch {
                identifier: KemIdentifier::Bb1Bls12_381Arkworks,
                declared_profile: KemCollaboratorProfile::ClassicalPairing {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                },
                expected_profile: KemCollaboratorProfile::DualCombiner {
                    hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                },
            },
            &[
                "bb1_bls12_381_arkworks",
                "pairing_and_hash_to_scalar",
                "keccak256",
                "bls12_381_cfrg_eip2537_fp12_be",
                "dual_lattice_and_pairing",
                "cshake256_wide",
                "bn254_eip197_fp12_be",
            ],
        ),
        (
            "collaborator_profile_lattice_only",
            KemCompositionRefusal::CollaboratorProfileMismatch {
                identifier: KemIdentifier::C12MpCat5,
                declared_profile: KemCollaboratorProfile::LatticeXofOnly,
                expected_profile: KemCollaboratorProfile::ClassicalPairing {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                },
            },
            &["c12_mp_cat5", "lattice_xof", "keccak256"],
        ),
        (
            "unsupported_suite_kdf",
            KemCompositionRefusal::UnsupportedSuiteKdf {
                identifier: KemIdentifier::C12MpCat5,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
            &["c12_mp_cat5", "module_lwe_cat5", "blake3_keyed"],
        ),
        (
            "unsupported_sidecar_wrap_suite",
            KemCompositionRefusal::UnsupportedSidecarWrapSuite {
                identifier: KemIdentifier::C12MpCat3,
                credential_form: CredentialForm::C12MpCat3Asset,
                sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            &["c12_mp_cat3", "c12_mp_cat3_asset", "blake3_keyed_classical"],
        ),
        (
            "unsupported_chain_forms",
            KemCompositionRefusal::UnsupportedChainForms {
                identifier: KemIdentifier::Bb1Bn254Arkworks,
                capability_choice: AlgebraicCapabilityChoice::Bn254,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            &["bb1_bn254_arkworks", "bn254", "pq"],
        ),
        (
            "unsupported_verifier_form",
            KemCompositionRefusal::UnsupportedVerifierForm {
                identifier: KemIdentifier::C12MpCat5,
                credential_form: CredentialForm::C12MpCat5Asset,
                verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
            &["c12_mp_cat5", "c12_mp_cat5_asset", "lnp22_ve_cat3_regime_b"],
        ),
        (
            "parameter_set_slot_mismatch",
            KemCompositionRefusal::ParameterSetSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Encapsulate,
                slot: KemInputSlot::ParameterSet,
                expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                actual_form: ParameterSetFormDescriptor::C12MpCat3Asset,
            },
            &[
                "c12_mp_cat5",
                "encapsulate",
                "parameter_set",
                "parameter_set_c12_mp_cat5_asset",
                "parameter_set_c12_mp_cat3_asset",
            ],
        ),
        (
            "issuance_secret_slot_mismatch",
            KemCompositionRefusal::IssuanceSecretSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                expected_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                actual_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            },
            &[
                "c12_mp_cat5",
                "issue",
                "issuance_secret",
                "issuance_secret_c12_mp_cat5_asset",
                "issuance_secret_boneh_boyen_bls12_381_asset",
            ],
        ),
        (
            "credential_slot_mismatch",
            KemCompositionRefusal::CredentialSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Decapsulate,
                slot: KemInputSlot::Credential,
                expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                actual_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
            },
            &[
                "c12_mp_cat5",
                "decapsulate",
                "credential",
                "credential_c12_mp_cat5_asset",
                "credential_boneh_boyen_bn254_asset",
            ],
        ),
        (
            "capsule_slot_mismatch",
            KemCompositionRefusal::CapsuleSlotFormMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Decapsulate,
                slot: KemInputSlot::Capsule,
                expected_form: CapsuleFormDescriptor::C12MpCat5Asset,
                actual_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
            },
            &[
                "c12_mp_cat5",
                "decapsulate",
                "capsule",
                "capsule_c12_mp_cat5_asset",
                "capsule_alternative_d_dual_entitlement",
            ],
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
            &[
                "c12_mp_cat5",
                "reissue",
                "source_credential",
                "asset_scope",
                "unscoped",
            ],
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
            &[
                "c12_mp_cat5",
                "issue",
                "identity_binding",
                "asset_scope",
                "entitlement_scope",
            ],
        ),
        (
            "identity_binding_capability_mismatch_entitlement",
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
            &[
                "bb1_bls12_381_arkworks",
                "bls12_381",
                "deployment_id_bytes64",
                "entitlement_id_protocol_bytes64",
            ],
        ),
        (
            "identity_binding_capability_mismatch_asset",
            KemCompositionRefusal::IdentityBindingCapabilityMismatch {
                identifier: KemIdentifier::DualC12Bls12_381,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IdentityBinding,
                capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                identity_binding: KemIdentityBindingForm::AssetDeployment {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            },
            &[
                "dual_c12_bls12_381",
                "dual_module_lwe_bls12_381",
                "deployment_id_bytes64",
            ],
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
            &[
                "dual_c12_bls12_381",
                "evm",
                "entitlement_id_evm_uint256",
                "entitlement_id_protocol_bytes64",
            ],
        ),
        (
            "unexpected_single_use_input_public",
            KemCompositionRefusal::UnexpectedSingleUseInputForOperation {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Setup,
                actual_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 48,
                },
            },
            &["c12_mp_cat5", "setup", "unscoped:public:signed_intent:48B"],
        ),
        (
            "single_use_payload_kind_mismatch",
            KemCompositionRefusal::SingleUseInputPayloadKindMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                expected_kind: SingleUsePayloadKind::Secret,
                actual_kind: SingleUsePayloadKind::Public,
            },
            &[
                "c12_mp_cat5",
                "issue",
                "issuance_secret",
                "secret",
                "public",
            ],
        ),
        (
            "single_use_scope_mismatch",
            KemCompositionRefusal::SingleUseInputScopeMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::EntitlementScope,
            },
            &[
                "c12_mp_cat5",
                "issue",
                "issuance_secret",
                "asset_scope",
                "entitlement_scope",
            ],
        ),
        (
            "single_use_secret_material_mismatch",
            KemCompositionRefusal::SingleUseInputSecretMaterialMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Reissue,
                slot: KemInputSlot::SourceCredential,
                expected_material: SecretMaterialKind::DecryptedCredential,
                expected_custody: SecretCustodyClass::MemoryOnly,
                actual_material: SecretMaterialKind::IssuanceSecret,
                actual_custody: SecretCustodyClass::CustodyProtected,
            },
            &[
                "c12_mp_cat5",
                "reissue",
                "source_credential",
                "decrypted_credential",
                "memory_only",
                "issuance_secret",
                "custody_protected",
            ],
        ),
        (
            "single_use_byte_length_out_of_bounds",
            KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds {
                identifier: KemIdentifier::C12MpCat5,
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
                actual_bytes: 0,
            },
            &[
                "c12_mp_cat5",
                "issue",
                "issuance_secret",
                "1",
                "262337",
                "0",
            ],
        ),
    ];
    let forbidden_debug_tokens = [
        "C12MpCat5",
        "C12MpCat3",
        "DualC12Bls12_381",
        "Bb1Bls12_381Arkworks",
        "Bb1Bn254Arkworks",
        "AlternativeDDualEntitlement",
        "PurePostQuantumLattice",
        "CustodyProtected",
        "MemoryOnly",
    ];

    // Act
    let rendered_cases = cases.map(|(case_name, refusal, expected_tokens)| {
        (case_name, refusal.to_string(), expected_tokens)
    });

    // Assert
    for (case_name, rendered, expected_tokens) in rendered_cases {
        assert!(!rendered.is_empty(), "case {case_name}");
        for expected_token in expected_tokens {
            assert!(
                rendered.contains(expected_token),
                "case {case_name}: missing `{expected_token}` in `{rendered}`"
            );
        }
        for debug_token in forbidden_debug_tokens {
            assert!(
                !rendered.contains(debug_token),
                "case {case_name}: leaked Debug token `{debug_token}` in `{rendered}`"
            );
        }
    }
} // kem_composition_refusal_display_renders_canonical_spellings_without_debug_or_secrets
