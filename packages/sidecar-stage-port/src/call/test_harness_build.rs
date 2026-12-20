//! Private `#[cfg(test)]` `build_header_sidecar` reference implementation for [`super::test_harness`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProduct, SidecarEntryProductReceiptParams,
};
use protocol_products::compatibility_suite::CompatibilityStatementReceiptParams;
use protocol_products::credential_forms::ParameterSetProductReceiptParams;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, ParameterSetDigest,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleRootParams, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    DecodeGroupIndexReceiptParams, DecodePieceGeometryReceiptParams,
};

use crate::declaration::{
    DecodeKeyedVerificationSidecarEntryParams, HeaderSidecarBundleForm,
    KeyedVerificationSidecarEntry, SidecarDeploymentIdentityInput, SidecarStageOperationKind,
};
use crate::error::{PreEffectSidecarRefusalDetail, SidecarStageError};
use crate::port::{
    BuildHeaderSidecarOutput, BuildHeaderSidecarParams, BuildHeaderSidecarPayload,
    SidecarBuildSourceInput,
};

use super::mock_fixtures::{build_sidecar_entry_for_params, canonical_root_for_scheme};
use super::mock_fixtures_bundle::{
    AlignedBundleFixtureParams, build_aligned_bundle_product, build_keyed_verification_entry,
};
use super::test_harness::{FaultMode, check_pgk_receipt, member_source_err, value_refusal};

struct DecodedBuildParts {
    dep: DeploymentId,
    digest: ParameterSetDigest,
    entries: Vec<SidecarEntryProduct>,
    keyed: Option<KeyedVerificationSidecarEntry>,
}

pub(super) fn execute_build(
    fault: FaultMode,
    params: BuildHeaderSidecarParams,
    payload: BuildHeaderSidecarPayload,
) -> Result<BuildHeaderSidecarOutput, Box<SidecarStageError>> {
    let op = SidecarStageOperationKind::BuildHeaderSidecar;
    if fault == FaultMode::PropagateOpaqueMemberError {
        return Err(member_source_err(
            op,
            payload.into_unconsumed_single_use_items(),
        ));
    }
    let input = payload.input;
    let plan = params.plan_params;
    let entry_form = SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
        .expect("plan resolves entry form");
    let check_res: Result<DecodedBuildParts, Box<PreEffectSidecarRefusalDetail>> = (|| {
        input
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: input.compatibility_statement.form_descriptor(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::CompatibilitySuite(e)))?;
        let dep = match &input.deployment_id {
            SidecarDeploymentIdentityInput::MultiUseInMemory(d) => {
                d.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::DeploymentIdentity(e)))?;
                d.clone()
            }
            SidecarDeploymentIdentityInput::SingleUseMoveOnly(d) => {
                let v = d
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::DeploymentIdentity(e)))?;
                DeploymentId::try_new(DeploymentIdConstructorParams {
                    form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                    view: v,
                })
                .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::DeploymentIdentity(e)))?
            }
        };
        let ps_view = input
            .parameter_set
            .decode_receipt(ParameterSetProductReceiptParams {
                accepted_form: input.parameter_set.form_descriptor(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::CredentialForms(e)))?;
        let digest = ps_view.parameter_set_digest().clone();
        let _geom_view = input
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: input.piece_geometry.form(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::PieceGeometry(e)))?;
        input
            .ciphertext_root
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: input.ciphertext_root.form(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::MerkleCommitment(e)))?;
        input
            .plaintext_commitment
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: input.plaintext_commitment.form(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::MerkleCommitment(e)))?;
        let mut entries = Vec::new();
        let keyed = match &input.build_source {
            SidecarBuildSourceInput::EncapsulateAndWrap { groups, .. } => {
                for g in groups {
                    let gv = g
                        .group_index
                        .decode_receipt(DecodeGroupIndexReceiptParams {
                            accepted_form: g.group_index.form(),
                        })
                        .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::PieceGeometry(e)))?;
                    check_pgk_receipt(&g.piece_group_key)?;
                    entries.push(build_sidecar_entry_for_params(
                        entry_form,
                        plan.counter_layout,
                        &dep,
                        &digest,
                        gv.group_index,
                        0x71,
                    ));
                }
                if plan.plaintext_disclosure_mode == PlaintextRootDisclosureMode::Keyed {
                    Some(build_keyed_verification_entry(
                        entry_form, &dep, &digest, 0x72,
                    ))
                } else {
                    None
                }
            }
            SidecarBuildSourceInput::PreWrappedEntries {
                entries: pre,
                keyed_verification_entry,
                ..
            } => {
                for e in pre {
                    e.decode_receipt(SidecarEntryProductReceiptParams {
                        accepted_form: entry_form,
                    })
                    .map_err(|err| {
                        Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(err))
                    })?;
                }
                if let Some(kv) = keyed_verification_entry {
                    kv.decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
                        accepted_form: entry_form,
                    })
                    .map_err(|err| Box::new(PreEffectSidecarRefusalDetail::Declaration(err)))?;
                }
                entries = pre.clone();
                keyed_verification_entry.clone()
            }
        };
        Ok(DecodedBuildParts {
            dep,
            digest,
            entries,
            keyed,
        })
    })();
    let DecodedBuildParts {
        dep,
        digest,
        entries,
        keyed,
    } = match check_res {
        Ok(ok) => ok,
        Err(detail) => {
            return Err(value_refusal(
                op,
                *detail,
                input.into_unconsumed_single_use_items(),
                fault,
            ));
        }
    };
    let mut bundle_form = HeaderSidecarBundleForm {
        authority_posture: plan.authority_posture,
        entry_form,
        piece_geometry_form: input.piece_geometry.form(),
        deployment_commitment_scheme: plan.deployment_commitment_scheme,
        merkle_codec_kind: plan.merkle_codec_kind,
        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
    };
    if fault == FaultMode::EmitWrongBuildBundleForm {
        bundle_form.merkle_codec_kind = match bundle_form.merkle_codec_kind {
            MerkleCodecKind::EvmAbi => MerkleCodecKind::FieldFrame,
            MerkleCodecKind::FieldFrame => MerkleCodecKind::EvmAbi,
        };
    }
    let root = canonical_root_for_scheme(plan.deployment_commitment_scheme, 0x79);
    let sidecar_bundle = build_aligned_bundle_product(AlignedBundleFixtureParams {
        form: bundle_form,
        deployment_id: &dep,
        parameter_set_digest: &digest,
        piece_geometry: input.piece_geometry,
        entries,
        keyed_verification_entry: keyed,
        sidecar_root_val: root,
        fill: 0x7A,
    });
    Ok(BuildHeaderSidecarOutput { sidecar_bundle })
}
