//! Unit tests for `KdfCompositionRefusal` `Display` and `std::error::Error::source` contracts and canonical `Ord` / `BTreeSet` ordering across acceptance records.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfContextKind,
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfKeyInputKind, KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode,
    KdfOutputKind, KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides,
    KdfSlotFormsOverrides, build_kdf_member_declaration, build_kdf_plan_params,
    build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDeps, KdfAcceptanceDepsOverrides, KdfAcceptanceParams,
    KdfAcceptanceParamsOverrides, KdfAcceptancePayload, KdfAcceptancePayloadOverrides,
    KdfAcceptedForms, KdfAcceptedFormsOverrides, KdfCompositionRefusal, KdfSuitePosture,
    KdfSuitePostureOverrides, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload, build_kdf_accepted_forms, build_kdf_suite_posture,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, CR-05, CR-11, BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DECLARATION, BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT
/// Contract: KdfCompositionRefusal satisfies Send + Sync + 'static, delegates Declaration(inner) Display and Error::source to KdfDeclarationError, and formats all 28 direct variants with canonical snake-case identifier spellings and Error::source() == None.
/// Arrange: one Declaration(KdfDeclarationError) refusal and one instance of each of the 28 direct KdfCompositionRefusal variants paired with an expected canonical token substring.
/// Act: check Send + Sync + 'static, format every variant via Display, and inspect std::error::Error::source.
/// Assert: Declaration matches inner.to_string() and downcasts via Error::source to Some(&inner); every direct variant renders non-empty text containing its canonical token and returns None from Error::source.
#[test]
fn kdf_composition_refusal_formats_canonical_secret_free_diagnostics_and_exposes_declaration_source()
 {
    // Arrange
    assert_send_sync_static::<KdfCompositionRefusal>();
    let inner_decl_error = KdfDeclarationError::PublicSingleUseOutputForbidden;
    let wrapped = KdfCompositionRefusal::Declaration(inner_decl_error.clone());
    let key_form_a = KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
    };
    let key_form_b = KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
    };
    let direct_cases = [
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: decrypted_credential_key_input_forbidden",
            KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
                slot: KdfInputSlot::SecondaryKey,
            },
            "secondary_key",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: operation_mode_not_admitted",
            KdfCompositionRefusal::OperationModeNotAdmitted {
                member: KdfIdentifier::Blake3Keyed,
                operation_mode: KdfOperationMode::DualPrfCombine,
            },
            "dual_prf_combine",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: domain_profile_not_admitted",
            KdfCompositionRefusal::DomainProfileNotAdmitted {
                member: KdfIdentifier::Blake3Keyed,
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
            },
            "kem_encapsulated_key",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: secondary_key_presence_mismatch",
            KdfCompositionRefusal::SecondaryKeyPresenceMismatch {
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                secondary_key_present: true,
            },
            "domain_separated_derivation",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: key_kind_not_admitted",
            KdfCompositionRefusal::KeyKindNotAdmitted {
                member: KdfIdentifier::Kmac256,
                slot: KdfInputSlot::PrimaryKey,
                key_kind: KdfKeyInputKind::SingleUseEncapsulatedKey,
            },
            "single_use_encapsulated_key",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: context_kind_not_admitted",
            KdfCompositionRefusal::ContextKindNotAdmitted {
                member: KdfIdentifier::Blake3Keyed,
                context_kind: KdfContextKind::PairwiseSessionTranscript,
            },
            "pairwise_session_transcript",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: customization_length_out_of_member_bounds",
            KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                actual_bytes: 20,
                min_bytes: 24,
                max_bytes: 64,
            },
            "24..=64",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: output_width_out_of_member_bounds",
            KdfCompositionRefusal::OutputWidthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                output_width: KdfOutputWidthDescriptor::Bits256,
                min_bytes: 64,
                max_bytes: 128,
            },
            "output_bits_256",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: key_length_out_of_member_bounds",
            KdfCompositionRefusal::KeyLengthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                slot: KdfInputSlot::SecondaryKey,
                actual_bytes: 64,
                min_bytes: 16,
                max_bytes: 48,
            },
            "16..=48",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: context_form_exceeds_member_ceiling",
            KdfCompositionRefusal::ContextFormExceedsMemberCeiling {
                member: KdfIdentifier::Kmac256,
                context_kind: KdfContextKind::DualKemCapsuleTranscript,
                required_capacity_bytes: 136_292,
                max_context_bytes: 136_291,
            },
            "dual_kem_capsule_transcript",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: profile_context_kind_mismatch",
            KdfCompositionRefusal::ProfileContextKindMismatch {
                domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
                expected_context_kind: Some(KdfContextKind::DeploymentPieceGroup),
                actual_context_kind: KdfContextKind::BoundedPublicTranscript,
            },
            "deployment_piece_group",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: output_kind_disallowed_for_profile",
            KdfCompositionRefusal::OutputKindDisallowedForProfile {
                domain_profile: KdfDomainProfile::SidecarWrappingMask,
                output_kind: KdfOutputKind::MultiUsePieceGroupKey,
            },
            "output_multi_use_piece_group_key",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: custody_protected_output_forbidden_for_profile",
            KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile {
                domain_profile: KdfDomainProfile::PieceGroupCapsuleCoins,
                material_kind: SecretMaterialKind::PublisherDerivationSeed,
            },
            "publisher_derivation_seed",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: encapsulated_key_input_disallowed_for_profile",
            KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile {
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                key_kind: KdfKeyInputKind::MultiUseEncapsulatedKey,
            },
            "multi_use_encapsulated_key",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: classical_member_post_quantum_capability_refused",
            KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused {
                member: KdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
            "module_lwe_cat5",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: sidecar_wrap_suite_mismatch",
            KdfCompositionRefusal::SidecarWrapSuiteMismatch {
                member: KdfIdentifier::Kmac256,
                expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            "kmac256_option_h1",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: sidecar_credential_form_mismatch",
            KdfCompositionRefusal::SidecarCredentialFormMismatch {
                context_credential_form: CredentialForm::C12MpCat5Asset,
                primary_key_credential_form: None,
            },
            "c12_mp_cat5_asset",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: piece_group_layout_binding_violation",
            KdfCompositionRefusal::PieceGroupLayoutBindingViolation {
                domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                context_counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            },
            "piece_group_key_aes256_ctr_64_iv_64_block",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: kem_encapsulated_lattice_relation_violation",
            KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation {
                primary_key_kind: KdfKeyInputKind::SingleUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                primary_key_custody_class: Some(SecretCustodyClass::CustodyProtected),
                primary_key_scope: Some(SingleUseScope::EntitlementScope),
                output_encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                context_credential_form: Some(CredentialForm::C12MpCat3Asset),
            },
            "custody_protected",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: dual_kem_halves_relation_violation",
            KdfCompositionRefusal::DualKemHalvesRelationViolation {
                primary_key: key_form_a,
                secondary_key: key_form_b,
                capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                output_scope: Some(SingleUseScope::AssetScope),
            },
            "capsule_alternative_d_dual_entitlement",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: q17g_hybrid_halves_relation_violation",
            KdfCompositionRefusal::Q17gHybridHalvesRelationViolation {
                primary_key_kind: KdfKeyInputKind::MultiUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                secondary_key_kind: KdfKeyInputKind::MultiUseSecret,
                secondary_key_bytes: KDF_OUTPUT_256_BYTES,
            },
            "multi_use_secret",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: single_use_scope_inheritance_mismatch",
            KdfCompositionRefusal::SingleUseScopeInheritanceMismatch {
                expected_output_scope: SingleUseScope::AssetScope,
                primary_key_scope: None,
            },
            "asset_scope",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: custom_dual_prf_scope_conflict",
            KdfCompositionRefusal::CustomDualPrfScopeConflict {
                primary_scope: IdentityScope::Asset,
                secondary_scope: IdentityScope::Entitlement,
            },
            "entitlement_scope",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: incoherent_suite_posture",
            KdfCompositionRefusal::IncoherentSuitePosture {
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
            "compatibility_statement_pure_pq_lattice",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: suite_kdf_member_mismatch",
            KdfCompositionRefusal::SuiteKdfMemberMismatch {
                member: KdfIdentifier::Kmac256,
                expected_suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
            "blake3_keyed",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: pairwise_profile_disallowed_in_deployment_suite",
            KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            },
            "q17g_hybrid_kem",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: first_finder_escrow_policy_violation",
            KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
                domain_profile: KdfDomainProfile::PublisherRoot,
                credential_form: CredentialForm::C12MpCat5Asset,
                attempted_scope: Some(IdentityScope::Entitlement),
            },
            "publisher_root",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT: suite_slot_binding_mismatch",
            KdfCompositionRefusal::SuiteSlotBindingMismatch {
                posture_credential_form: CredentialForm::C12MpCat5Asset,
                posture_counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                bound_credential_form: Some(CredentialForm::C12MpCat3Asset),
                bound_identity_scope: Some(IdentityScope::Asset),
                bound_counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            },
            "aes_ctr_64_iv_64_block",
        ),
    ];

    // Act
    let wrapped_text = wrapped.to_string();
    let wrapped_source = wrapped
        .source()
        .and_then(|cause| cause.downcast_ref::<KdfDeclarationError>());

    // Assert
    assert_eq!(wrapped_text, inner_decl_error.to_string());
    assert_eq!(wrapped_source, Some(&inner_decl_error));
    for (case_name, variant, expected_token) in direct_cases {
        let rendered = variant.to_string();
        assert!(
            rendered.contains(expected_token),
            "{case_name}: expected token `{expected_token}` in `{rendered}`"
        );
        assert!(
            variant.source().is_none(),
            "{case_name}: unexpected source on `{rendered}`"
        );
    }
} // kdf_composition_refusal_formats_canonical_secret_free_diagnostics_and_exposes_declaration_source

/// Covers: IC-05, CR-05, CR-11, BRANCH-ORDERED-ACCEPTANCE-RECORDS
/// Contract: KdfSuitePosture, KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, and KdfAcceptedForms derive deterministic ascending Ord consistent with BTreeSet iteration order.
/// Arrange: distinct instances of KdfSuitePosture, KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, and KdfAcceptedForms varying fields in declared closed-set order.
/// Act: compare adjacent pairs via Ord::cmp and collect reverse-ordered slices into BTreeSet instances.
/// Assert: every sequence is strictly ascending (or Equal on fieldless KdfAcceptanceDeps) and BTreeSet iteration reproduces the canonical ascending sequence.
#[test]
fn acceptance_records_order_deterministically_under_ord_and_btreeset() {
    // Arrange
    let posture_first = build_kdf_suite_posture(KdfSuitePostureOverrides {
        authority_posture: Some(Some(DeploymentAuthorityPosture::FirstFinderEscrow)),
        ..KdfSuitePostureOverrides::default()
    });
    let posture_second = build_kdf_suite_posture(KdfSuitePostureOverrides {
        authority_posture: Some(Some(DeploymentAuthorityPosture::ExplicitPublisher)),
        ..KdfSuitePostureOverrides::default()
    });
    let posture_third = build_kdf_suite_posture(KdfSuitePostureOverrides {
        statement_form: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
        suite_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
        capability_choice: Some(AlgebraicCapabilityChoice::Bls12_381),
        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
        ..KdfSuitePostureOverrides::default()
    });

    let deps_a = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let deps_b = KdfAcceptanceDeps;

    let params_kmac_root = build_kdf_acceptance_params(KdfAcceptanceParamsOverrides::default());
    let params_kmac_asset = build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::AssetSeed),
                ..KdfPlanParamsConstructorParamsOverrides::default()
            },
        )),
        ..KdfAcceptanceParamsOverrides::default()
    });
    let params_blake3_root = build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
        declaration: Some(build_kdf_member_declaration(
            KdfMemberDeclarationConstructorParamsOverrides {
                member: Some(KdfIdentifier::Blake3Keyed),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            },
        )),
        ..KdfAcceptanceParamsOverrides::default()
    });

    let payload_public = build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default());
    let payload_pairwise = build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
        slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
            derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
            ..KdfSlotFormsOverrides::default()
        })),
    });

    let accepted_kmac_root = build_kdf_accepted_forms(KdfAcceptedFormsOverrides::default());
    let accepted_kmac_asset = build_kdf_accepted_forms(KdfAcceptedFormsOverrides {
        domain_profile: Some(KdfDomainProfile::AssetSeed),
        output_form: Some(
            crate::declaration::KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                },
            },
        ),
        ..KdfAcceptedFormsOverrides::default()
    });
    let accepted_blake3_root = build_kdf_accepted_forms(KdfAcceptedFormsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
        ..KdfAcceptedFormsOverrides::default()
    });

    // Act
    let posture_set: BTreeSet<KdfSuitePosture> = [posture_third, posture_second, posture_first]
        .into_iter()
        .collect();
    let deps_set: BTreeSet<KdfAcceptanceDeps> = [deps_a, deps_b].into_iter().collect();
    let params_set: BTreeSet<KdfAcceptanceParams> = [
        params_blake3_root.clone(),
        params_kmac_asset.clone(),
        params_kmac_root.clone(),
    ]
    .into_iter()
    .collect();
    let payload_set: BTreeSet<KdfAcceptancePayload> =
        [payload_pairwise, payload_public].into_iter().collect();
    let accepted_set: BTreeSet<KdfAcceptedForms> = [
        accepted_blake3_root,
        accepted_kmac_asset,
        accepted_kmac_root,
    ]
    .into_iter()
    .collect();

    // Assert
    assert!(posture_first < posture_second && posture_second < posture_third);
    assert_eq!(
        posture_set.into_iter().collect::<Vec<_>>(),
        vec![posture_first, posture_second, posture_third]
    );
    assert_eq!(deps_a.cmp(&deps_b), std::cmp::Ordering::Equal);
    assert_eq!(deps_set.len(), 1);
    assert!(params_kmac_root < params_kmac_asset && params_kmac_asset < params_blake3_root);
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        vec![params_kmac_root, params_kmac_asset, params_blake3_root]
    );
    assert!(payload_public < payload_pairwise);
    assert_eq!(
        payload_set.into_iter().collect::<Vec<_>>(),
        vec![payload_public, payload_pairwise]
    );
    assert!(accepted_kmac_root < accepted_kmac_asset && accepted_kmac_asset < accepted_blake3_root);
    assert_eq!(
        accepted_set.into_iter().collect::<Vec<_>>(),
        vec![
            accepted_kmac_root,
            accepted_kmac_asset,
            accepted_blake3_root
        ]
    );
} // acceptance_records_order_deterministically_under_ord_and_btreeset
