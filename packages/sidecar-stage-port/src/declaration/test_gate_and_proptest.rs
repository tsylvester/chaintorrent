//! Unit conformance tests for [`ValidatedSidecarGateProduct`] strict 4-phase pre-decapsulation validation and boundary `decode_receipt` refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardReceiptParams, build_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, GroupIndexConstructorParamsOverrides,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, build_group_index,
};

use super::mock_fixtures::{build_aligned_gate_fixture_context, build_geometry_product_for_groups};
use super::{
    DecodeValidatedSidecarGateParamsOverrides, MAX_SIDECAR_GROUPS_PER_BUILD, SidecarLocatorSetKind,
    SidecarStageDeclarationError, SidecarValidationPhase, SidecarValidationTargetScope,
    ValidatedSidecarGateConstructorParamsOverrides, ValidatedSidecarGateFormOverrides,
    ValidatedSidecarGateProduct, ValidatedSidecarGateProductOverrides,
    build_decode_validated_sidecar_gate_params, build_validated_sidecar_gate_constructor_params,
    build_validated_sidecar_gate_form, build_validated_sidecar_gate_product,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-GATE-PHASE-ORDER-OR-RECEIPT-REFUSAL
/// Contract: ValidatedSidecarGateProduct::try_new executes SidecarValidationPhase::ALL in strict fail-closed pre-decapsulation sequence, refusing Phase 1 ahead of Phase 2..4, Phase 2 ahead of Phase 3..4 (including FullSidecarBundle group-count ceilings), Phase 3 ahead of Phase 4, and Phase 4 before emission, while decode_receipt refuses form/version/frame corruptions.
/// Arrange: multi-fault gate constructor inputs placing simultaneous faults in (Phase 1 + Phase 2), (Phase 2 target_group_index + Phase 3), (Phase 2 FullSidecarBundle MAX_SIDECAR_GROUPS_PER_BUILD + 1 + Phase 3), (Phase 3 + Phase 4), and Phase 4 alone, plus mutated gate wrappers for decode_receipt.
/// Act: invoke ValidatedSidecarGateProduct::try_new across all five phase-ordered fault cases and decode_receipt across form-mismatch, empty, unsupported-version, and trailing-byte wrappers.
/// Assert: each multi-fault try_new call halts at the earliest violated SidecarValidationPhase, and each corrupt wrapper fails decode_receipt with the exact expected error.
#[test]
fn validated_sidecar_gate_enforces_strict_four_phase_pre_decapsulation_order_and_receipt_refusals()
{
    // Arrange
    let slice_form = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
        target_scope: Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice),
        ..ValidatedSidecarGateFormOverrides::default()
    });
    let base_ctx = build_aligned_gate_fixture_context(
        slice_form,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        2,
        0,
        0x4A,
    );

    // Phase 1 + Phase 2 simultaneous fault: missing required release_set AND out-of-range target_group_index (99).
    let mut p1_and_p2_view = base_ctx.gate_view.clone();
    p1_and_p2_view.target_group_index =
        Some(build_group_index(GroupIndexConstructorParamsOverrides {
            index: Some(99),
        }));
    let p1_params = build_validated_sidecar_gate_constructor_params(
        &base_ctx.hash_card,
        None,
        &base_ctx.parameter_set,
        ValidatedSidecarGateConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(p1_and_p2_view),
        },
    );

    // Phase 2 + Phase 3 simultaneous fault: out-of-range target_group_index (99) AND unlisted parameter_set_digest.
    let mut p2_and_p3_view = base_ctx.gate_view.clone();
    p2_and_p3_view.target_group_index =
        Some(build_group_index(GroupIndexConstructorParamsOverrides {
            index: Some(99),
        }));
    p2_and_p3_view.parameter_set_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let p2_params = build_validated_sidecar_gate_constructor_params(
        &base_ctx.hash_card,
        base_ctx.admitted_release_set.as_ref(),
        &base_ctx.parameter_set,
        ValidatedSidecarGateConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(p2_and_p3_view),
        },
    );

    // Phase 2 FullSidecarBundle group_count ceiling + Phase 3 simultaneous fault: geometry exceeds MAX_SIDECAR_GROUPS_PER_BUILD AND unlisted parameter_set_digest.
    let full_form = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides::default());
    let full_ctx = build_aligned_gate_fixture_context(
        full_form,
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        0,
        0,
        0x4C,
    );
    let over_ceiling_geom = build_geometry_product_for_groups(
        full_form.piece_geometry_form,
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        u64::try_from(MAX_SIDECAR_GROUPS_PER_BUILD + 1).expect("ceiling + 1 fits u64"),
    );
    let mut over_ceiling_hc_view = full_ctx
        .hash_card
        .decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: full_form.hash_card_form,
            admitted_release_set: full_ctx.admitted_release_set.as_ref(),
        })
        .expect("aligned full hash card decodes");
    over_ceiling_hc_view.piece_geometry = over_ceiling_geom.clone();
    let over_ceiling_hc =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(full_form.hash_card_form),
            view: Some(over_ceiling_hc_view),
        });
    let mut p2_ceiling_and_p3_view = full_ctx.gate_view.clone();
    p2_ceiling_and_p3_view.piece_geometry = over_ceiling_geom;
    p2_ceiling_and_p3_view.parameter_set_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let p2_ceiling_params = build_validated_sidecar_gate_constructor_params(
        &over_ceiling_hc,
        full_ctx.admitted_release_set.as_ref(),
        &full_ctx.parameter_set,
        ValidatedSidecarGateConstructorParamsOverrides {
            form: Some(full_form),
            view: Some(p2_ceiling_and_p3_view),
        },
    );

    // Phase 3 + Phase 4 simultaneous fault: empty authenticated_locators AND empty validated_entries.
    let mut p3_and_p4_view = base_ctx.gate_view.clone();
    p3_and_p4_view.authenticated_locators.clear();
    p3_and_p4_view.validated_entries.clear();
    let p3_params = build_validated_sidecar_gate_constructor_params(
        &base_ctx.hash_card,
        base_ctx.admitted_release_set.as_ref(),
        &base_ctx.parameter_set,
        ValidatedSidecarGateConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(p3_and_p4_view),
        },
    );

    // Phase 4 fault alone: empty validated_entries after Phases 1..3 pass.
    let mut p4_only_view = base_ctx.gate_view.clone();
    p4_only_view.validated_entries.clear();
    let p4_params = build_validated_sidecar_gate_constructor_params(
        &base_ctx.hash_card,
        base_ctx.admitted_release_set.as_ref(),
        &base_ctx.parameter_set,
        ValidatedSidecarGateConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(p4_only_view),
        },
    );

    let valid_gate =
        build_validated_sidecar_gate_product(ValidatedSidecarGateProductOverrides::default());
    let other_gate_form = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
        locator_set_kind: Some(SidecarLocatorSetKind::BitTorrentV1Only),
        ..ValidatedSidecarGateFormOverrides::default()
    });
    let empty_gate = ValidatedSidecarGateProduct {
        form: valid_gate.form(),
        encoding: Vec::new(),
    };
    let bad_ver_gate = ValidatedSidecarGateProduct {
        form: valid_gate.form(),
        encoding: vec![9_u8, 0, 0, 0, 0],
    };
    let mut trailing_bytes = valid_gate.encoding.clone();
    trailing_bytes.push(0_u8);
    let trailing_gate = ValidatedSidecarGateProduct {
        form: valid_gate.form(),
        encoding: trailing_bytes,
    };

    // Act
    let r_p1 = ValidatedSidecarGateProduct::try_new(p1_params);
    let r_p2 = ValidatedSidecarGateProduct::try_new(p2_params);
    let r_p2_ceiling = ValidatedSidecarGateProduct::try_new(p2_ceiling_params);
    let r_p3 = ValidatedSidecarGateProduct::try_new(p3_params);
    let r_p4 = ValidatedSidecarGateProduct::try_new(p4_params);
    let r_form_mismatch = valid_gate.decode_receipt(build_decode_validated_sidecar_gate_params(
        DecodeValidatedSidecarGateParamsOverrides {
            accepted_form: Some(other_gate_form),
        },
    ));
    let r_empty = empty_gate.decode_receipt(build_decode_validated_sidecar_gate_params(
        DecodeValidatedSidecarGateParamsOverrides::default(),
    ));
    let r_bad_ver = bad_ver_gate.decode_receipt(build_decode_validated_sidecar_gate_params(
        DecodeValidatedSidecarGateParamsOverrides::default(),
    ));
    let r_trailing = trailing_gate.decode_receipt(build_decode_validated_sidecar_gate_params(
        DecodeValidatedSidecarGateParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        r_p1,
        Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::ReleaseAndHashCardAdmission,
            }
        )
    );
    assert_eq!(
        r_p2,
        Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
            }
        )
    );
    assert_eq!(
        r_p2_ceiling,
        Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
            }
        )
    );
    assert_eq!(
        r_p3,
        Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            }
        )
    );
    assert_eq!(
        r_p4,
        Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness,
            }
        )
    );
    assert_eq!(
        r_form_mismatch,
        Err(SidecarStageDeclarationError::GateReceiptFormDisagreement {
            expected_form: other_gate_form,
            actual_form: valid_gate.form(),
        })
    );
    assert_eq!(
        r_empty,
        Err(SidecarStageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        r_bad_ver,
        Err(SidecarStageDeclarationError::UnsupportedEncodingVersion { wire_tag: 9_u8 })
    );
    assert_eq!(
        r_trailing,
        Err(SidecarStageDeclarationError::MalformedCanonicalFrame)
    );
} // validated_sidecar_gate_enforces_strict_four_phase_pre_decapsulation_order_and_receipt_refusals

/// Covers: CR-06, CR-11, EC-01, BRANCH-GATE-VALID-AND-PROJECTIONS
/// Contract: ValidatedSidecarGateProduct::try_new admits FullSidecarBundle and SingleGroupVerifiedSlice views across single-transport and multi-homed sidecar locator sets without rejecting multi-homed DeploymentHashCardProduct records, and round-trips decode_receipt.
/// Arrange: a multi-homed ExplicitPublisherConfidential Keyed FullSidecarBundle gate form and a BitTorrentV1Only SingleGroupVerifiedSlice gate form validated against multi-homed hash cards.
/// Act: construct both ValidatedSidecarGateProduct wrappers via try_new, inspect form(), decode via decode_receipt, and inspect completed_phases().
/// Assert: both wrappers round-trip their exact ValidatedSidecarGateView, multi-homed gate preserves 2 locators while single-transport gate admits 1 BitTorrentV1 locator against a multi-homed hash card, and completed_phases() equals SidecarValidationPhase::ALL.
#[test]
fn validated_sidecar_gate_round_trips_full_bundle_single_slice_and_multi_homed_locators() {
    // Arrange
    let multi_keyed_form = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
        hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
        entry_form: Some(SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256),
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
        locator_set_kind: Some(SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream),
        target_scope: Some(SidecarValidationTargetScope::FullSidecarBundle),
        ..ValidatedSidecarGateFormOverrides::default()
    });
    let multi_ctx = build_aligned_gate_fixture_context(
        multi_keyed_form,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        2,
        0,
        0x62,
    );
    let expected_multi_view = multi_ctx.gate_view.clone();

    let single_bt_slice_form =
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
            locator_set_kind: Some(SidecarLocatorSetKind::BitTorrentV1Only),
            target_scope: Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice),
            ..ValidatedSidecarGateFormOverrides::default()
        });
    let single_ctx = build_aligned_gate_fixture_context(
        single_bt_slice_form,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        3,
        2,
        0x68,
    );
    let expected_single_view = single_ctx.gate_view.clone();

    // Act
    let multi_gate = build_validated_sidecar_gate_product(ValidatedSidecarGateProductOverrides {
        hash_card: Some(multi_ctx.hash_card),
        admitted_release_set: Some(multi_ctx.admitted_release_set),
        parameter_set: Some(multi_ctx.parameter_set),
        form: Some(multi_keyed_form),
        view: Some(multi_ctx.gate_view),
    });
    let decoded_multi = multi_gate
        .decode_receipt(build_decode_validated_sidecar_gate_params(
            DecodeValidatedSidecarGateParamsOverrides {
                accepted_form: Some(multi_keyed_form),
            },
        ))
        .expect("multi-homed Keyed gate decodes");

    let single_gate = build_validated_sidecar_gate_product(ValidatedSidecarGateProductOverrides {
        hash_card: Some(single_ctx.hash_card),
        admitted_release_set: Some(single_ctx.admitted_release_set),
        parameter_set: Some(single_ctx.parameter_set),
        form: Some(single_bt_slice_form),
        view: Some(single_ctx.gate_view),
    });
    let decoded_single = single_gate
        .decode_receipt(build_decode_validated_sidecar_gate_params(
            DecodeValidatedSidecarGateParamsOverrides {
                accepted_form: Some(single_bt_slice_form),
            },
        ))
        .expect("single-slice BitTorrentV1Only gate decodes");

    // Assert
    assert_eq!(multi_gate.form(), multi_keyed_form);
    assert_eq!(decoded_multi.authenticated_locators.len(), 2);
    assert!(decoded_multi.validated_keyed_verification_entry.is_some());
    assert_eq!(
        decoded_multi.completed_phases(),
        SidecarValidationPhase::ALL
    );
    assert_eq!(decoded_multi, expected_multi_view);

    assert_eq!(single_gate.form(), single_bt_slice_form);
    assert_eq!(decoded_single.authenticated_locators.len(), 1);
    assert_eq!(decoded_single.validated_entries.len(), 1);
    assert_eq!(
        decoded_single.target_group_index.map(|g| g.index()),
        Some(2_u64)
    );
    assert_eq!(decoded_single, expected_single_view);
} // validated_sidecar_gate_round_trips_full_bundle_single_slice_and_multi_homed_locators
