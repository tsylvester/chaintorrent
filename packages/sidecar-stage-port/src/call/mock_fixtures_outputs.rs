//! Internal `test-support` aligned output synthesis and single-use descriptor projections for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, WrappedPieceGroupKeyViewOverrides,
    build_wrapped_piece_group_key_product, build_wrapped_piece_group_key_view,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use protocol_products::piece_geometry::{
    GroupIndexConstructorParamsOverrides, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    build_group_index,
};

use crate::declaration::{
    HeaderSidecarBundleForm, SidecarCapsuleCoinInput, SidecarDeploymentIdentityInput,
    SidecarEncapsulatedKeyInput, SidecarPieceGroupKeyInput, SidecarStagePlanParams,
};
use crate::error::SidecarUnconsumedItemDescriptor;
use crate::port::{
    BuildHeaderSidecarOutput, SidecarBuildSourceInput, SidecarStageInput, SidecarStageOutput,
    UnwrapPieceGroupKeyOutput, WrapPieceGroupKeyOutput,
};

use super::mock_fixtures::{
    build_dep_id, build_param_digest, build_piece_group_key_output_carrier,
    build_sidecar_entry_for_params, canonical_root_for_scheme,
};
use super::mock_fixtures_bundle::{
    AlignedBundleFixtureParams, build_aligned_bundle_product, build_geometry_product,
    build_keyed_verification_entry, piece_geometry_form_from_parts,
};
use super::mock_fixtures_validate::build_aligned_validate_output_for_plan;

pub(super) fn build_aligned_output_for_plan_params(
    plan_params: SidecarStagePlanParams,
) -> SidecarStageOutput {
    let dep = build_dep_id(0x31);
    let digest = build_param_digest(0x41);
    let g_idx = build_group_index(GroupIndexConstructorParamsOverrides { index: Some(0) });
    match plan_params {
        SidecarStagePlanParams::WrapPieceGroupKey(plan) => {
            let entry_form =
                SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
                    .expect("plan resolves SidecarEntryFormDescriptor");
            let wrapped_form =
                WrappedPieceGroupKeyFormDescriptor::resolve(plan.wrap_suite, plan.counter_layout);
            let wrapped_piece_group_key = build_wrapped_piece_group_key_product(
                WrappedPieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(wrapped_form),
                    view: Some(build_wrapped_piece_group_key_view(
                        WrappedPieceGroupKeyViewOverrides {
                            wrap_suite: Some(plan.wrap_suite),
                            counter_layout: Some(plan.counter_layout),
                            deployment_id: Some(dep.clone()),
                            parameter_set_digest: Some(digest.clone()),
                            group_index: Some(g_idx),
                            wrapped_key_bytes: Some([0x51; AES_256_PIECE_GROUP_KEY_BYTES]),
                        },
                    )),
                },
            );
            let sidecar_entry = build_sidecar_entry_for_params(
                entry_form,
                plan.counter_layout,
                &dep,
                &digest,
                g_idx,
                0x51,
            );
            SidecarStageOutput::WrapPieceGroupKey(WrapPieceGroupKeyOutput {
                wrapped_piece_group_key,
                sidecar_entry,
            })
        }
        SidecarStagePlanParams::UnwrapPieceGroupKey(plan) => {
            SidecarStageOutput::UnwrapPieceGroupKey(UnwrapPieceGroupKeyOutput {
                piece_group_key: build_piece_group_key_output_carrier(
                    plan.counter_layout,
                    plan.emitted_piece_group_key_custody,
                    dep,
                    g_idx,
                    0x61,
                ),
            })
        }
        SidecarStagePlanParams::BuildHeaderSidecar(plan) => {
            let entry_form =
                SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
                    .expect("plan resolves SidecarEntryFormDescriptor");
            let geometry_form = piece_geometry_form_from_parts(
                plan.geometry_wire_encoding,
                plan.counter_layout,
                plan.extent_wire_width,
            );
            let bundle_form = HeaderSidecarBundleForm {
                authority_posture: plan.authority_posture,
                entry_form,
                piece_geometry_form: geometry_form,
                deployment_commitment_scheme: plan.deployment_commitment_scheme,
                merkle_codec_kind: plan.merkle_codec_kind,
                plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
            };
            let piece_geometry = build_geometry_product(
                geometry_form,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
            );
            let entries = vec![build_sidecar_entry_for_params(
                entry_form,
                plan.counter_layout,
                &dep,
                &digest,
                g_idx,
                0x71,
            )];
            let keyed = if plan.plaintext_disclosure_mode == PlaintextRootDisclosureMode::Keyed {
                Some(build_keyed_verification_entry(
                    entry_form, &dep, &digest, 0x72,
                ))
            } else {
                None
            };
            let root = canonical_root_for_scheme(plan.deployment_commitment_scheme, 0x73);
            let sidecar_bundle = build_aligned_bundle_product(AlignedBundleFixtureParams {
                form: bundle_form,
                deployment_id: &dep,
                parameter_set_digest: &digest,
                piece_geometry,
                entries,
                keyed_verification_entry: keyed,
                sidecar_root_val: root,
                fill: 0x74,
            });
            SidecarStageOutput::BuildHeaderSidecar(BuildHeaderSidecarOutput { sidecar_bundle })
        }
        SidecarStagePlanParams::ValidateManifestAndSidecar(plan) => {
            SidecarStageOutput::ValidateManifestAndSidecar(build_aligned_validate_output_for_plan(
                plan, 0x81,
            ))
        }
    }
}

pub(super) fn project_unconsumed_descriptors_from_input(
    input: &SidecarStageInput,
) -> Vec<SidecarUnconsumedItemDescriptor> {
    match input {
        SidecarStageInput::WrapPieceGroupKey(wrap) => {
            let mut out = Vec::new();
            if let SidecarEncapsulatedKeyInput::SingleUseMoveOnly(encap) = &wrap.encapsulated_key {
                out.push(SidecarUnconsumedItemDescriptor::EncapsulatedKey(
                    encap.form_descriptor(),
                ));
            }
            if let SidecarPieceGroupKeyInput::SingleUseMoveOnly(pgk) = &wrap.piece_group_key {
                out.push(SidecarUnconsumedItemDescriptor::PieceGroupKey(
                    pgk.form_descriptor(),
                ));
            }
            out
        }
        SidecarStageInput::UnwrapPieceGroupKey(unwrap) => {
            let mut out = Vec::new();
            if let SidecarEncapsulatedKeyInput::SingleUseMoveOnly(encap) = &unwrap.encapsulated_key
            {
                out.push(SidecarUnconsumedItemDescriptor::EncapsulatedKey(
                    encap.form_descriptor(),
                ));
            }
            out
        }
        SidecarStageInput::BuildHeaderSidecar(build) => {
            let mut out = Vec::new();
            if let SidecarDeploymentIdentityInput::SingleUseMoveOnly(dep) = &build.deployment_id {
                out.push(SidecarUnconsumedItemDescriptor::DeploymentIdentity(
                    dep.form_descriptor(),
                ));
            }
            if let SidecarBuildSourceInput::EncapsulateAndWrap {
                groups,
                keyed_verification,
                ..
            } = &build.build_source
            {
                for group in groups {
                    if let SidecarPieceGroupKeyInput::SingleUseMoveOnly(pgk) =
                        &group.piece_group_key
                    {
                        out.push(SidecarUnconsumedItemDescriptor::PieceGroupKey(
                            pgk.form_descriptor(),
                        ));
                    }
                    if let Some(SidecarCapsuleCoinInput::SingleUseEntropy(coins)) =
                        &group.capsule_coins
                    {
                        out.push(SidecarUnconsumedItemDescriptor::CapsuleCoins(
                            coins.form_descriptor(),
                        ));
                    }
                }
                if let Some(kv) = keyed_verification
                    && let Some(SidecarCapsuleCoinInput::SingleUseEntropy(coins)) =
                        &kv.capsule_coins
                {
                    out.push(SidecarUnconsumedItemDescriptor::CapsuleCoins(
                        coins.form_descriptor(),
                    ));
                }
            }
            out
        }
        SidecarStageInput::ValidateManifestAndSidecar(_) => Vec::new(),
    }
}
