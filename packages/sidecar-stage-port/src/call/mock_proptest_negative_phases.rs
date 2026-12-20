//! Shrinking negative-case `proptest` generators for pre-decapsulation Phases 1–4 and `MalformedCanonicalEncoding` across [`super`].

#![allow(clippy::expect_used)]

use proptest::prelude::Strategy;
use proptest::prop_oneof;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, arb_malformed_capsule_product,
    arb_malformed_sidecar_entry_product,
};
use protocol_products::compatibility_suite::arb_malformed_deployment_hash_card_product;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest,
};
use protocol_products::merkle_commitment::{MerkleRootForm, arb_malformed_merkle_root_product};
use protocol_products::piece_geometry::{
    GroupIndexConstructorParamsOverrides, GroupIndexForm, GroupIndexProductOverrides,
    GroupIndexViewOverrides, MIN_PIECE_SIZE_BYTES, MalformedGroupIndexStrategyParams,
    MalformedPieceGeometryStrategyParams, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    arb_malformed_group_index_product, arb_malformed_piece_geometry_product, build_group_index,
    build_group_index_product, build_group_index_view,
};
use protocol_products::swarm_locators::{
    SwarmLocatorForm, arb_malformed_swarm_locator_product_for_form,
};

use crate::declaration::{
    HeaderSidecarBundleForm, KeyCustodyLifecycleMode, SidecarLocatorSetKind,
    SidecarStageMemberDeclaration, SidecarStagePlanParams, SidecarValidationPhase,
    SidecarValidationTargetScope, SidecarWrapPlanParams,
    arb_malformed_header_sidecar_bundle_for_form,
    malformed_header_sidecar_bundle_regression_fixtures,
};
use crate::port::{SidecarStageInput, SidecarVerificationCarrierInput};

use super::interface::SidecarStageCallParams;
use super::interface_contract::{SidecarConsumerRefusalCategory, SidecarNegativeCallCaseStrategy};
use super::mock_fixtures::{
    build_dep_id, build_param_digest, build_parameter_set_for_form, canonical_root_for_scheme,
};
use super::mock_fixtures_bundle::{
    build_geometry_product, group_index_form_from_wire, piece_geometry_form_from_parts,
};
use super::mock_fixtures_ops::build_aligned_wrap_input;
use super::mock_fixtures_validate::{
    SidecarLocatorFixtureParams, build_aligned_validate_input, build_sidecar_locators_with_count,
};
use super::mock_proptest_negative::{find_validate_plan, find_wrap_plan, make_negative_case};

pub(super) fn arb_phase1_case(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let id = declaration.identifier();
    let val_plan = find_validate_plan(declaration, false);
    let dep_mismatch_arm = (0x20_u8..=0xCF_u8)
        .prop_map(move |seed| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.deployment_id = build_dep_id(seed ^ 0x55);
            make_negative_case(
                SidecarConsumerRefusalCategory::PreDecapsulationHashCardOrRelease,
                Some(SidecarValidationPhase::ReleaseAndHashCardAdmission),
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();
    let malformed_hc_arm = (
        arb_malformed_deployment_hash_card_product(val_plan.hash_card_form),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_hc, seed)| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.hash_card = bad_hc;
            make_negative_case(
                SidecarConsumerRefusalCategory::PreDecapsulationHashCardOrRelease,
                Some(SidecarValidationPhase::ReleaseAndHashCardAdmission),
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();
    prop_oneof![dep_mismatch_arm, malformed_hc_arm].boxed()
}

pub(super) fn arb_phase2_case(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let id = declaration.identifier();
    let val_plan = find_validate_plan(declaration, true);
    let geom_form = piece_geometry_form_from_parts(
        val_plan.geometry_wire_encoding,
        val_plan.counter_layout,
        val_plan.extent_wire_width,
    );
    let oob_or_mismatch_arm = (0x20_u8..=0xCF_u8)
        .prop_map(move |seed| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            if val_plan.target_scope == SidecarValidationTargetScope::SingleGroupVerifiedSlice {
                let oob =
                    build_group_index(GroupIndexConstructorParamsOverrides { index: Some(7) });
                input.target_group_index =
                    Some(build_group_index_product(GroupIndexProductOverrides {
                        form: Some(group_index_form_from_wire(val_plan.geometry_wire_encoding)),
                        view: Some(build_group_index_view(GroupIndexViewOverrides {
                            group_index: Some(oob),
                        })),
                    }));
            } else {
                input.piece_geometry = build_geometry_product(
                    geom_form,
                    MIN_PIECE_SIZE_BYTES,
                    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                    3,
                );
            }
            make_negative_case(
                SidecarConsumerRefusalCategory::PreDecapsulationGeometryOrCounterBounds,
                Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds),
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();
    let malformed_geom_arm = (
        arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
            form: geom_form,
        }),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_geom, seed)| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.piece_geometry = bad_geom;
            make_negative_case(
                SidecarConsumerRefusalCategory::PreDecapsulationGeometryOrCounterBounds,
                Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds),
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();
    prop_oneof![oob_or_mismatch_arm, malformed_geom_arm].boxed()
}

pub(super) fn arb_phase3_case(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let id = declaration.identifier();
    let val_plan = find_validate_plan(declaration, false);
    let non_live_param_arm = (0x20_u8..=0xCF_u8)
        .prop_map(move |seed| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.parameter_set = build_parameter_set_for_form(
                val_plan.credential_form,
                build_param_digest(seed ^ 0x77),
            );
            make_negative_case(
                SidecarConsumerRefusalCategory::PreDecapsulationLiveSetOrSidecarRoot,
                Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot),
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();
    let wrong_locator_root_arm = (0x20_u8..=0xCF_u8)
        .prop_map(move |seed| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            let wrong_root =
                canonical_root_for_scheme(val_plan.deployment_commitment_scheme, seed ^ 0x6F);
            input.sidecar_locators =
                build_sidecar_locators_with_count(SidecarLocatorFixtureParams {
                    locator_set_kind: val_plan.locator_set_kind,
                    scheme_id: val_plan.deployment_commitment_scheme,
                    codec_kind: val_plan.swarm_codec_kind,
                    deployment_id: &input.deployment_id,
                    parameter_set_digest: &build_param_digest(seed ^ 0x15),
                    sidecar_root: wrong_root,
                    count: 1,
                    seed,
                });
            make_negative_case(
                SidecarConsumerRefusalCategory::PreDecapsulationLiveSetOrSidecarRoot,
                Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot),
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();
    prop_oneof![non_live_param_arm, wrong_locator_root_arm].boxed()
}

pub(super) fn arb_phase4_case(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let id = declaration.identifier();
    let val_plan = find_validate_plan(declaration, true);
    let entry_form =
        SidecarEntryFormDescriptor::resolve(val_plan.credential_form, val_plan.wrap_suite)
            .expect("validate plan resolves SidecarEntryFormDescriptor");
    (
        arb_malformed_sidecar_entry_product(entry_form),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_entry, seed)| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            match &mut input.verification_carrier {
                SidecarVerificationCarrierInput::VerifiedGroupSlice {
                    candidate_entry, ..
                } => {
                    *candidate_entry = bad_entry;
                }
                SidecarVerificationCarrierInput::FullBundle(bundle) => {
                    let malformed =
                        malformed_header_sidecar_bundle_regression_fixtures(bundle.form());
                    if let Some(first) = malformed.into_iter().next() {
                        *bundle = first;
                    }
                }
            }
            make_negative_case(
                SidecarConsumerRefusalCategory::PreDecapsulationEntryOrCapsule,
                Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness),
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed()
}

pub(super) fn arb_malformed_encoding_case(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let id = declaration.identifier();
    let wrap_plan = find_wrap_plan(declaration);
    let su_wrap_plan = SidecarWrapPlanParams {
        encapsulated_key_custody: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        piece_group_key_custody: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        ..wrap_plan
    };
    let cap_form = CapsuleFormDescriptor::from_credential_form(su_wrap_plan.credential_form);
    let val_plan = find_validate_plan(declaration, false);

    let bad_dep_arm = (
        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_dep, seed)| {
            let mut input = build_aligned_wrap_input(su_wrap_plan, 0, seed);
            input.deployment_id = bad_dep;
            make_negative_case(
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
                },
                SidecarStageInput::WrapPieceGroupKey(input),
            )
        })
        .boxed();

    let bad_digest_arm = (
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_digest, seed)| {
            let mut input = build_aligned_wrap_input(su_wrap_plan, 0, seed);
            input.parameter_set_digest = bad_digest;
            make_negative_case(
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
                },
                SidecarStageInput::WrapPieceGroupKey(input),
            )
        })
        .boxed();

    let bad_gidx_arm = (
        arb_malformed_group_index_product(MalformedGroupIndexStrategyParams {
            form: GroupIndexForm::EvmAbi,
        }),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_idx, seed)| {
            let mut input = build_aligned_wrap_input(su_wrap_plan, 0, seed);
            input.group_index = bad_idx;
            make_negative_case(
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
                },
                SidecarStageInput::WrapPieceGroupKey(input),
            )
        })
        .boxed();

    let bad_cap_arm = (arb_malformed_capsule_product(cap_form), 0x20_u8..=0xCF_u8)
        .prop_map(move |(bad_cap, seed)| {
            let mut input = build_aligned_wrap_input(su_wrap_plan, 0, seed);
            input.capsule = bad_cap;
            make_negative_case(
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
                },
                SidecarStageInput::WrapPieceGroupKey(input),
            )
        })
        .boxed();

    let bad_root_arm = (
        arb_malformed_merkle_root_product(MerkleRootForm::Sidecar {
            scheme_id: val_plan.deployment_commitment_scheme,
            codec_kind: val_plan.merkle_codec_kind,
        }),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_root, seed)| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.expected_sidecar_root = bad_root;
            make_negative_case(
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();

    let bad_loc_form = match val_plan.locator_set_kind {
        SidecarLocatorSetKind::BitTorrentV1Only => {
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: val_plan.deployment_commitment_scheme,
                codec_kind: val_plan.swarm_codec_kind,
            }
        }
        SidecarLocatorSetKind::MerkleStreamNativeOnly
        | SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream => {
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: val_plan.deployment_commitment_scheme,
                codec_kind: val_plan.swarm_codec_kind,
            }
        }
    };
    let bad_loc_arm = (
        arb_malformed_swarm_locator_product_for_form(bad_loc_form),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_loc, seed)| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.sidecar_locators = vec![bad_loc];
            make_negative_case(
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();

    let bundle_form = HeaderSidecarBundleForm {
        authority_posture: val_plan.hash_card_form.authority_posture(),
        entry_form: SidecarEntryFormDescriptor::resolve(
            val_plan.credential_form,
            val_plan.wrap_suite,
        )
        .expect("validate plan resolves entry form"),
        piece_geometry_form: piece_geometry_form_from_parts(
            val_plan.geometry_wire_encoding,
            val_plan.counter_layout,
            val_plan.extent_wire_width,
        ),
        deployment_commitment_scheme: val_plan.deployment_commitment_scheme,
        merkle_codec_kind: val_plan.merkle_codec_kind,
        plaintext_disclosure_mode: val_plan.plaintext_disclosure_mode,
    };
    let bad_bundle_arm = (
        arb_malformed_header_sidecar_bundle_for_form(bundle_form),
        0x20_u8..=0xCF_u8,
    )
        .prop_map(move |(bad_bundle, seed)| {
            let mut full_plan = val_plan;
            full_plan.target_scope = SidecarValidationTargetScope::FullSidecarBundle;
            let mut input = build_aligned_validate_input(
                full_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.verification_carrier = SidecarVerificationCarrierInput::FullBundle(bad_bundle);
            make_negative_case(
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(full_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();

    prop_oneof![
        bad_dep_arm,
        bad_digest_arm,
        bad_gidx_arm,
        bad_cap_arm,
        bad_root_arm,
        bad_loc_arm,
        bad_bundle_arm,
    ]
    .boxed()
}
