//! Unit tests for derivation-context structs and `KdfContextInput` projections, byte-ceiling checks, and metadata-only `Debug` and `Display`.

use protocol_products::capsule_and_key_forms::{CapsuleFormDescriptor, SidecarWrapSuiteIdentifier};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{KdfContextFormDescriptor, KdfContextKind, MAX_KDF_CONTEXT_BYTES};

use super::{
    BoundedPublicTranscriptContextOverrides, DeploymentPieceGroupContextOverrides,
    DualKemCapsuleTranscriptContextOverrides, KdfContextInput,
    PairwiseSessionTranscriptContextOverrides, SidecarParameterSetGroupContextOverrides,
    build_bounded_public_transcript_context, build_deployment_piece_group_context,
    build_dual_kem_capsule_transcript_context, build_pairwise_session_transcript_context,
    build_sidecar_parameter_set_group_context,
};

/// Covers: CR-05@v2, BRANCH-CONTEXT-BOUNDED-AND-PAIRWISE-TRANSCRIPT-PROJECTIONS
/// Contract: BoundedPublicTranscriptContext and PairwiseSessionTranscriptContext report exact byte lengths and ceiling checks (0..=MAX vs 1..=MAX), and KdfContextInput projects transcript descriptors and None for structured product metadata.
/// Arrange: empty, boundary-maximum, and over-ceiling BoundedPublicTranscriptContext and PairwiseSessionTranscriptContext fixtures wrapped in KdfContextInput.
/// Act: evaluate byte_length, ceiling predicates, form_descriptor, kind, transcript_byte_length, and structured product projections.
/// Assert: empty bounded transcript passes ceiling while empty pairwise transcript fails, MAX_KDF_CONTEXT_BYTES passes both, MAX_KDF_CONTEXT_BYTES + 1 fails both, and structured projections return None.
#[test]
fn context_transcript_variants_project_descriptors_byte_lengths_and_ceilings() {
    // Arrange
    let empty_bounded =
        build_bounded_public_transcript_context(BoundedPublicTranscriptContextOverrides {
            transcript_bytes: Some(Vec::new()),
        });
    let max_bounded =
        build_bounded_public_transcript_context(BoundedPublicTranscriptContextOverrides {
            transcript_bytes: Some(vec![0x11_u8; MAX_KDF_CONTEXT_BYTES]),
        });
    let over_bounded =
        build_bounded_public_transcript_context(BoundedPublicTranscriptContextOverrides {
            transcript_bytes: Some(vec![0x11_u8; MAX_KDF_CONTEXT_BYTES.saturating_add(1)]),
        });
    let empty_pairwise =
        build_pairwise_session_transcript_context(PairwiseSessionTranscriptContextOverrides {
            transcript_bytes: Some(Vec::new()),
        });
    let min_pairwise =
        build_pairwise_session_transcript_context(PairwiseSessionTranscriptContextOverrides {
            transcript_bytes: Some(vec![0x22_u8; 1]),
        });
    let max_pairwise =
        build_pairwise_session_transcript_context(PairwiseSessionTranscriptContextOverrides {
            transcript_bytes: Some(vec![0x22_u8; MAX_KDF_CONTEXT_BYTES]),
        });
    let over_pairwise =
        build_pairwise_session_transcript_context(PairwiseSessionTranscriptContextOverrides {
            transcript_bytes: Some(vec![0x22_u8; MAX_KDF_CONTEXT_BYTES.saturating_add(1)]),
        });
    let bounded_carrier = KdfContextInput::BoundedPublicTranscript(empty_bounded.clone());
    let pairwise_carrier = KdfContextInput::PairwiseSessionTranscript(min_pairwise.clone());

    // Act
    let bounded_checks = (
        empty_bounded.byte_length(),
        empty_bounded.is_within_declared_ceiling(),
        max_bounded.byte_length(),
        max_bounded.is_within_declared_ceiling(),
        over_bounded.is_within_declared_ceiling(),
    );
    let pairwise_checks = (
        empty_pairwise.byte_length(),
        empty_pairwise.is_non_empty_within_declared_ceiling(),
        min_pairwise.is_non_empty_within_declared_ceiling(),
        max_pairwise.is_non_empty_within_declared_ceiling(),
        over_pairwise.is_non_empty_within_declared_ceiling(),
    );

    // Assert
    assert_eq!(
        bounded_checks,
        (0_usize, true, MAX_KDF_CONTEXT_BYTES, true, false)
    );
    assert_eq!(pairwise_checks, (0_usize, false, true, true, false));
    assert_eq!(
        bounded_carrier.form_descriptor(),
        KdfContextFormDescriptor::BoundedPublicTranscript
    );
    assert_eq!(
        bounded_carrier.kind(),
        KdfContextKind::BoundedPublicTranscript
    );
    assert_eq!(bounded_carrier.transcript_byte_length(), Some(0_usize));
    assert_eq!(bounded_carrier.counter_layout(), None);
    assert_eq!(bounded_carrier.credential_form(), None);
    assert_eq!(bounded_carrier.capability_choice(), None);
    assert_eq!(bounded_carrier.wrap_suite(), None);
    assert_eq!(bounded_carrier.suite_kdf_identifier(), None);
    assert_eq!(
        pairwise_carrier.form_descriptor(),
        KdfContextFormDescriptor::PairwiseSessionTranscript
    );
    assert_eq!(
        pairwise_carrier.kind(),
        KdfContextKind::PairwiseSessionTranscript
    );
    assert_eq!(pairwise_carrier.transcript_byte_length(), Some(1_usize));
    assert_eq!(pairwise_carrier.counter_layout(), None);
    assert_eq!(pairwise_carrier.credential_form(), None);
    assert_eq!(pairwise_carrier.capability_choice(), None);
    assert_eq!(pairwise_carrier.wrap_suite(), None);
    assert_eq!(pairwise_carrier.suite_kdf_identifier(), None);
} // context_transcript_variants_project_descriptors_byte_lengths_and_ceilings

/// Covers: CR-05@v2, CR-11, BRANCH-CONTEXT-STRUCTURED-PRODUCT-PROJECTIONS
/// Contract: DeploymentPieceGroupContext, SidecarParameterSetGroupContext, and DualKemCapsuleTranscriptContext project KdfContextFormDescriptor and geometric, credential, capability, wrap-suite, and SuiteKdfIdentifier metadata without decoding private product bytes.
/// Arrange: DeploymentPieceGroupContext (EvmAbi, NinetySixIvThirtyTwo), SidecarParameterSetGroupContext for Kmac256OptionH1 and Blake3KeyedClassical, and DualKemCapsuleTranscriptContext.
/// Act: query struct-level form_descriptor / suite_kdf_identifier and KdfContextInput projections on all four structured contexts.
/// Assert: descriptors match each carried product's closed form descriptor, transcript_byte_length is None, and suite_kdf_identifier is Some(Kmac256 / Blake3Keyed) on SidecarParameterSetGroup and None on DeploymentPieceGroup and DualKemCapsuleTranscript.
#[test]
fn context_structured_product_variants_project_descriptors_and_suite_metadata() {
    // Arrange
    let evm_group = protocol_products::piece_geometry::build_group_index_product(
        protocol_products::piece_geometry::GroupIndexProductOverrides {
            form: Some(GroupIndexForm::EvmAbi),
            view: None,
        },
    );
    let deployment_ctx =
        build_deployment_piece_group_context(DeploymentPieceGroupContextOverrides {
            group_index: Some(evm_group),
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            ..DeploymentPieceGroupContextOverrides::default()
        });
    let sidecar_kmac_ctx = build_sidecar_parameter_set_group_context(
        SidecarParameterSetGroupContextOverrides::default(),
    );
    let sidecar_blake3_ctx =
        build_sidecar_parameter_set_group_context(SidecarParameterSetGroupContextOverrides {
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            ..SidecarParameterSetGroupContextOverrides::default()
        });
    let dual_ctx = build_dual_kem_capsule_transcript_context(
        DualKemCapsuleTranscriptContextOverrides::default(),
    );

    // Act
    let dep_input = KdfContextInput::DeploymentPieceGroup(deployment_ctx.clone());
    let kmac_input = KdfContextInput::SidecarParameterSetGroup(sidecar_kmac_ctx.clone());
    let blake3_input = KdfContextInput::SidecarParameterSetGroup(sidecar_blake3_ctx.clone());
    let dual_input = KdfContextInput::DualKemCapsuleTranscript(dual_ctx.clone());

    // Assert
    let expected_dep_form = KdfContextFormDescriptor::DeploymentPieceGroup {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
    };
    assert_eq!(deployment_ctx.form_descriptor(), expected_dep_form);
    assert_eq!(dep_input.form_descriptor(), expected_dep_form);
    assert_eq!(dep_input.kind(), KdfContextKind::DeploymentPieceGroup);
    assert_eq!(dep_input.transcript_byte_length(), None);
    assert_eq!(
        dep_input.counter_layout(),
        Some(CounterLayout::NinetySixIvThirtyTwo)
    );
    assert_eq!(dep_input.credential_form(), None);
    assert_eq!(dep_input.capability_choice(), None);
    assert_eq!(dep_input.wrap_suite(), None);
    assert_eq!(dep_input.suite_kdf_identifier(), None);

    let expected_kmac_form = KdfContextFormDescriptor::SidecarParameterSetGroup {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::FieldFrame,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    };
    assert_eq!(sidecar_kmac_ctx.form_descriptor(), expected_kmac_form);
    assert_eq!(
        sidecar_kmac_ctx.suite_kdf_identifier(),
        SuiteKdfIdentifier::Kmac256
    );
    assert_eq!(kmac_input.form_descriptor(), expected_kmac_form);
    assert_eq!(kmac_input.kind(), KdfContextKind::SidecarParameterSetGroup);
    assert_eq!(kmac_input.transcript_byte_length(), None);
    assert_eq!(
        kmac_input.counter_layout(),
        Some(CounterLayout::SixtyFourIvSixtyFour)
    );
    assert_eq!(
        kmac_input.credential_form(),
        Some(CredentialForm::C12MpCat5Asset)
    );
    assert_eq!(
        kmac_input.capability_choice(),
        Some(AlgebraicCapabilityChoice::ModuleLweCat5)
    );
    assert_eq!(
        kmac_input.wrap_suite(),
        Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1)
    );
    assert_eq!(
        kmac_input.suite_kdf_identifier(),
        Some(SuiteKdfIdentifier::Kmac256)
    );
    assert_eq!(
        sidecar_blake3_ctx.suite_kdf_identifier(),
        SuiteKdfIdentifier::Blake3Keyed
    );
    assert_eq!(
        blake3_input.suite_kdf_identifier(),
        Some(SuiteKdfIdentifier::Blake3Keyed)
    );
    assert_eq!(
        blake3_input.capability_choice(),
        Some(AlgebraicCapabilityChoice::Bls12_381)
    );

    let expected_dual_form = KdfContextFormDescriptor::DualKemCapsuleTranscript {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::FieldFrame,
        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
    };
    assert_eq!(dual_ctx.form_descriptor(), expected_dual_form);
    assert_eq!(dual_input.form_descriptor(), expected_dual_form);
    assert_eq!(dual_input.kind(), KdfContextKind::DualKemCapsuleTranscript);
    assert_eq!(dual_input.transcript_byte_length(), None);
    assert_eq!(dual_input.counter_layout(), None);
    assert_eq!(
        dual_input.credential_form(),
        Some(CredentialForm::AlternativeDDualEntitlement)
    );
    assert_eq!(
        dual_input.capability_choice(),
        Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
    );
    assert_eq!(dual_input.wrap_suite(), None);
    assert_eq!(dual_input.suite_kdf_identifier(), None);
} // context_structured_product_variants_project_descriptors_and_suite_metadata

/// Covers: CR-05@v2, BRANCH-CONTEXT-DEBUG-AND-DISPLAY-METADATA-ONLY
/// Contract: Debug and Display on every derivation-context struct and KdfContextInput variant emit bounded kind, byte-length, and closed form-descriptor spellings alone without dumping raw transcript bytes.
/// Arrange: all five context structs and KdfContextInput variants, with sentinel ASCII markers in both byte-transcript structs.
/// Act: format every context struct and KdfContextInput variant via Debug and Display.
/// Assert: formatted outputs include KdfContextKind::name(), byte lengths or closed descriptor names, and omit raw transcript sentinel strings.
#[test]
fn context_debug_and_display_render_metadata_only_without_raw_transcripts() {
    // Arrange
    let bounded =
        build_bounded_public_transcript_context(BoundedPublicTranscriptContextOverrides {
            transcript_bytes: Some(b"RAW_BOUNDED_TRANSCRIPT_SENTINEL".to_vec()),
        });
    let deployment =
        build_deployment_piece_group_context(DeploymentPieceGroupContextOverrides::default());
    let sidecar = build_sidecar_parameter_set_group_context(
        SidecarParameterSetGroupContextOverrides::default(),
    );
    let dual = build_dual_kem_capsule_transcript_context(
        DualKemCapsuleTranscriptContextOverrides::default(),
    );
    let pairwise =
        build_pairwise_session_transcript_context(PairwiseSessionTranscriptContextOverrides {
            transcript_bytes: Some(b"RAW_PAIRWISE_TRANSCRIPT_SENTINEL".to_vec()),
        });
    let variants = [
        KdfContextInput::BoundedPublicTranscript(bounded.clone()),
        KdfContextInput::DeploymentPieceGroup(deployment.clone()),
        KdfContextInput::SidecarParameterSetGroup(sidecar.clone()),
        KdfContextInput::DualKemCapsuleTranscript(dual.clone()),
        KdfContextInput::PairwiseSessionTranscript(pairwise.clone()),
    ];

    // Act
    let struct_texts = [
        format!("{bounded:?}"),
        format!("{bounded}"),
        format!("{deployment:?}"),
        format!("{deployment}"),
        format!("{sidecar:?}"),
        format!("{sidecar}"),
        format!("{dual:?}"),
        format!("{dual}"),
        format!("{pairwise:?}"),
        format!("{pairwise}"),
    ];
    let enum_texts: Vec<(String, String)> = variants
        .iter()
        .map(|ctx| (format!("{ctx:?}"), format!("{ctx}")))
        .collect();

    // Assert
    for text in &struct_texts {
        assert!(!text.contains("RAW_BOUNDED_TRANSCRIPT_SENTINEL"));
        assert!(!text.contains("RAW_PAIRWISE_TRANSCRIPT_SENTINEL"));
    }
    assert!(struct_texts[0].contains("BoundedPublicTranscriptContext"));
    assert!(struct_texts[1].contains("bounded_public_transcript"));
    assert!(struct_texts[1].contains("31"));
    assert!(struct_texts[2].contains("DeploymentPieceGroupContext"));
    assert!(struct_texts[3].contains("deployment_piece_group"));
    assert!(struct_texts[3].contains("deployment_id_bytes64"));
    assert!(struct_texts[4].contains("SidecarParameterSetGroupContext"));
    assert!(struct_texts[5].contains("sidecar_parameter_set_group"));
    assert!(struct_texts[5].contains("kmac256_option_h1"));
    assert!(struct_texts[6].contains("DualKemCapsuleTranscriptContext"));
    assert!(struct_texts[7].contains("dual_kem_capsule_transcript"));
    assert!(struct_texts[7].contains("capsule_alternative_d_dual_entitlement"));
    assert!(struct_texts[8].contains("PairwiseSessionTranscriptContext"));
    assert!(struct_texts[9].contains("pairwise_session_transcript"));
    assert!(struct_texts[9].contains("32"));
    let expected_enum_markers = [
        ("BoundedPublicTranscript", "bounded_public_transcript"),
        ("DeploymentPieceGroup", "deployment_piece_group"),
        ("SidecarParameterSetGroup", "sidecar_parameter_set_group"),
        ("DualKemCapsuleTranscript", "dual_kem_capsule_transcript"),
        ("PairwiseSessionTranscript", "pairwise_session_transcript"),
    ];
    for ((debug_text, display_text), (expected_debug_arm, expected_kind_name)) in
        enum_texts.iter().zip(&expected_enum_markers)
    {
        assert!(debug_text.contains(expected_debug_arm));
        assert!(debug_text.contains(expected_kind_name));
        assert!(display_text.contains(expected_kind_name));
        assert!(!debug_text.contains("RAW_BOUNDED_TRANSCRIPT_SENTINEL"));
        assert!(!debug_text.contains("RAW_PAIRWISE_TRANSCRIPT_SENTINEL"));
        assert!(!display_text.contains("RAW_BOUNDED_TRANSCRIPT_SENTINEL"));
        assert!(!display_text.contains("RAW_PAIRWISE_TRANSCRIPT_SENTINEL"));
    }
} // context_debug_and_display_render_metadata_only_without_raw_transcripts
