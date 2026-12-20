//! Private `#[cfg(test)]` 4-phase `validate_manifest_and_sidecar` reference implementation for [`super::test_harness`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProductReceiptParams,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, DeploymentHashCardReceiptParams,
    ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::credential_forms::ParameterSetProductReceiptParams;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams, MerkleCodecKind,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    DecodeGroupIndexReceiptParams, DecodePieceGeometryReceiptParams, ResolveGroupSpanParams,
};
use protocol_products::swarm_locators::{DecodeSwarmLocatorParams, SwarmLocatorTargetView};

use crate::declaration::{
    DecodeHeaderSidecarBundleParams, DecodeKeyedVerificationSidecarEntryParams,
    SidecarReleaseAdmissionPolicy, SidecarStageDeclarationError, SidecarStageIdentifier,
    SidecarStageOperationKind, SidecarValidationPhase, ValidatedSidecarGateConstructorParams,
    ValidatedSidecarGateForm, ValidatedSidecarGateProduct, ValidatedSidecarGateView,
};
use crate::error::{
    RefusalWithoutRecoveryErrorParams, SidecarStageDisposition, SidecarStageError,
    SidecarStageRefusalDetail,
};
use crate::port::{
    SidecarVerificationCarrierInput, ValidateManifestAndSidecarOutput,
    ValidateManifestAndSidecarParams, ValidateManifestAndSidecarPayload,
};

use super::mock_fixtures_validate::build_aligned_validate_output_for_plan;
use super::test_harness::{FaultMode, member_source_err};

fn phase_err(phase: SidecarValidationPhase, fault: FaultMode) -> Box<SidecarStageError> {
    let reported_phase = if fault == FaultMode::ReturnWrongValidationPhase {
        match phase {
            SidecarValidationPhase::ReleaseAndHashCardAdmission => {
                SidecarValidationPhase::EntryAndCapsuleWellFormedness
            }
            SidecarValidationPhase::ManifestGeometryAndExtentBounds
            | SidecarValidationPhase::LiveParameterSetAndSidecarRoot
            | SidecarValidationPhase::EntryAndCapsuleWellFormedness => {
                SidecarValidationPhase::ReleaseAndHashCardAdmission
            }
        }
    } else {
        phase
    };
    let disposition = if fault == FaultMode::ReturnPreEffectFailureInsteadOfValueRefusal {
        SidecarStageDisposition::PreEffectFailure
    } else {
        SidecarStageDisposition::ValueRefusal
    };
    Box::new(SidecarStageError::from_refusal_without_recovery(
        RefusalWithoutRecoveryErrorParams {
            disposition,
            operation: Some(SidecarStageOperationKind::ValidateManifestAndSidecar),
            member_identifier: Some(SidecarStageIdentifier::SidecarStage),
            detail: SidecarStageRefusalDetail::Declaration(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: reported_phase,
                },
            ),
        },
    ))
}

pub(super) fn execute_validate(
    fault: FaultMode,
    params: ValidateManifestAndSidecarParams,
    payload: ValidateManifestAndSidecarPayload,
) -> Result<ValidateManifestAndSidecarOutput, Box<SidecarStageError>> {
    let op = SidecarStageOperationKind::ValidateManifestAndSidecar;
    if fault == FaultMode::PropagateOpaqueMemberError {
        return Err(member_source_err(op, Vec::new()));
    }
    let plan = params.plan_params;
    if fault == FaultMode::AcceptNegativeValidate {
        return Ok(build_aligned_validate_output_for_plan(plan, 0x99));
    }
    let input = payload.input;
    let entry_form = SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
        .expect("plan resolves entry form");

    // Phase 1: ReleaseAndHashCardAdmission
    let hc_view = input
        .hash_card
        .decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: plan.hash_card_form,
            admitted_release_set: input.release_compatibility_set.as_ref(),
        })
        .map_err(|_| phase_err(SidecarValidationPhase::ReleaseAndHashCardAdmission, fault))?;
    let stmt_view = input
        .compatibility_statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: input.compatibility_statement.form_descriptor(),
        })
        .map_err(|_| phase_err(SidecarValidationPhase::ReleaseAndHashCardAdmission, fault))?;
    input
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(|_| phase_err(SidecarValidationPhase::ReleaseAndHashCardAdmission, fault))?;
    if hc_view.deployment_id != input.deployment_id
        || hc_view.compatibility_statement != input.compatibility_statement
    {
        return Err(phase_err(
            SidecarValidationPhase::ReleaseAndHashCardAdmission,
            fault,
        ));
    }
    if let SidecarReleaseAdmissionPolicy::EnforceReleaseSet(rf) = plan.release_admission_policy {
        let Some(rel) = &input.release_compatibility_set else {
            return Err(phase_err(
                SidecarValidationPhase::ReleaseAndHashCardAdmission,
                fault,
            ));
        };
        let rel_view = rel
            .decode_receipt(ReleaseCompatibilitySetReceiptParams { accepted_form: rf })
            .map_err(|_| phase_err(SidecarValidationPhase::ReleaseAndHashCardAdmission, fault))?;
        if !rel_view
            .admitted_statements
            .contains(&input.compatibility_statement)
        {
            return Err(phase_err(
                SidecarValidationPhase::ReleaseAndHashCardAdmission,
                fault,
            ));
        }
    }

    // Phase 2: ManifestGeometryAndExtentBounds
    let geom_view = input
        .piece_geometry
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: input.piece_geometry.form(),
        })
        .map_err(|_| {
            phase_err(
                SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                fault,
            )
        })?;
    if hc_view.piece_geometry != input.piece_geometry {
        return Err(phase_err(
            SidecarValidationPhase::ManifestGeometryAndExtentBounds,
            fault,
        ));
    }
    let decoded_target_group = match &input.target_group_index {
        Some(idx_prod) => {
            let gv = idx_prod
                .decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: idx_prod.form(),
                })
                .map_err(|_| {
                    phase_err(
                        SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                        fault,
                    )
                })?;
            if geom_view
                .geometry
                .resolve_group(ResolveGroupSpanParams {
                    group_index: gv.group_index,
                })
                .is_err()
            {
                return Err(phase_err(
                    SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                    fault,
                ));
            }
            Some(gv.group_index)
        }
        None => None,
    };

    // Phase 3: LiveParameterSetAndSidecarRoot
    let ps_view = input
        .parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: input.parameter_set.form_descriptor(),
        })
        .map_err(|_| {
            phase_err(
                SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                fault,
            )
        })?;
    let digest = ps_view.parameter_set_digest().clone();
    let root_view = input
        .expected_sidecar_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: input.expected_sidecar_root.form(),
        })
        .map_err(|_| {
            phase_err(
                SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                fault,
            )
        })?;
    let MerkleRootView::Sidecar {
        root: expected_root_val,
        ..
    } = root_view.view
    else {
        return Err(phase_err(
            SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            fault,
        ));
    };
    let Some(live_binding) = hc_view
        .live_sidecars
        .iter()
        .find(|entry| entry.parameter_set_digest == digest)
    else {
        return Err(phase_err(
            SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            fault,
        ));
    };
    if live_binding.sidecar_root != expected_root_val {
        return Err(phase_err(
            SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            fault,
        ));
    }
    for loc in &input.sidecar_locators {
        let loc_view = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: loc.form(),
            })
            .map_err(|_| {
                phase_err(
                    SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                    fault,
                )
            })?;
        match loc_view.view.target {
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            } if deployment_id == input.deployment_id
                && parameter_set_digest == digest
                && object_root == expected_root_val => {}
            SwarmLocatorTargetView::RootOnly { .. }
            | SwarmLocatorTargetView::DeploymentCiphertext { .. }
            | SwarmLocatorTargetView::DeploymentSidecar { .. } => {
                return Err(phase_err(
                    SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                    fault,
                ));
            }
        }
    }

    // Phase 4: EntryAndCapsuleWellFormedness
    let (validated_entries, validated_keyed) = match &input.verification_carrier {
        SidecarVerificationCarrierInput::FullBundle(bundle) => {
            let b_view = bundle
                .decode_receipt(DecodeHeaderSidecarBundleParams {
                    accepted_form: bundle.form(),
                })
                .map_err(|_| {
                    phase_err(SidecarValidationPhase::EntryAndCapsuleWellFormedness, fault)
                })?;
            if b_view.deployment_id != input.deployment_id || b_view.parameter_set_digest != digest
            {
                return Err(phase_err(
                    SidecarValidationPhase::EntryAndCapsuleWellFormedness,
                    fault,
                ));
            }
            (b_view.entries, b_view.keyed_verification_entry)
        }
        SidecarVerificationCarrierInput::VerifiedGroupSlice {
            verified_slice,
            candidate_entry,
            candidate_keyed_verification_entry,
        } => {
            verified_slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: verified_slice.form(),
                })
                .map_err(|_| {
                    phase_err(SidecarValidationPhase::EntryAndCapsuleWellFormedness, fault)
                })?;
            let e_view = candidate_entry
                .decode_receipt(SidecarEntryProductReceiptParams {
                    accepted_form: entry_form,
                })
                .map_err(|_| {
                    phase_err(SidecarValidationPhase::EntryAndCapsuleWellFormedness, fault)
                })?;
            if e_view.deployment_id != input.deployment_id
                || e_view.parameter_set_digest() != &digest
                || Some(e_view.group_index) != decoded_target_group
            {
                return Err(phase_err(
                    SidecarValidationPhase::EntryAndCapsuleWellFormedness,
                    fault,
                ));
            }
            if let Some(kv) = candidate_keyed_verification_entry {
                kv.decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
                    accepted_form: entry_form,
                })
                .map_err(|_| {
                    phase_err(SidecarValidationPhase::EntryAndCapsuleWellFormedness, fault)
                })?;
            }
            (
                vec![candidate_entry.clone()],
                candidate_keyed_verification_entry.clone(),
            )
        }
    };

    let mut gate_form = ValidatedSidecarGateForm {
        hash_card_form: plan.hash_card_form,
        release_admission_policy: plan.release_admission_policy,
        entry_form,
        piece_geometry_form: input.piece_geometry.form(),
        deployment_commitment_scheme: plan.deployment_commitment_scheme,
        merkle_codec_kind: plan.merkle_codec_kind,
        swarm_codec_kind: plan.swarm_codec_kind,
        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
        locator_set_kind: plan.locator_set_kind,
        target_scope: plan.target_scope,
    };
    let mut final_root = input.expected_sidecar_root;
    if fault == FaultMode::EmitWrongValidateGateForm {
        gate_form.merkle_codec_kind = match gate_form.merkle_codec_kind {
            MerkleCodecKind::EvmAbi => MerkleCodecKind::FieldFrame,
            MerkleCodecKind::FieldFrame => MerkleCodecKind::EvmAbi,
        };
        final_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(gate_form.sidecar_root_form()),
            view: Some(MerkleRootView::Sidecar {
                scheme_id: plan.deployment_commitment_scheme,
                root: expected_root_val,
            }),
        });
    }
    let validated_gate =
        ValidatedSidecarGateProduct::try_new(ValidatedSidecarGateConstructorParams {
            hash_card: &input.hash_card,
            admitted_release_set: input.release_compatibility_set.as_ref(),
            parameter_set: &input.parameter_set,
            form: gate_form,
            view: ValidatedSidecarGateView {
                deployment_id: input.deployment_id,
                compatibility_suite_id: stmt_view.common().suite_id.clone(),
                parameter_set_digest: digest,
                piece_geometry: input.piece_geometry,
                sidecar_root: final_root,
                authenticated_locators: input.sidecar_locators,
                validated_entries,
                validated_keyed_verification_entry: validated_keyed,
                target_group_index: decoded_target_group,
            },
        })
        .map_err(|_| phase_err(SidecarValidationPhase::EntryAndCapsuleWellFormedness, fault))?;
    Ok(ValidateManifestAndSidecarOutput { validated_gate })
}
