//! Deterministic [`SidecarStagePlanParams::resolve_output_form`] implementation for [`super`].

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::CounterLayout;

use crate::derivation_context::DerivationContextForm;

use super::interface::{
    HeaderSidecarBundleForm, SidecarBuildSourceSlotForm, SidecarInputSlot,
    SidecarPieceGroupKeySlotForm, SidecarReleaseAdmissionPolicy, SidecarResolveOutputFormReturn,
    SidecarStageDeclarationError, SidecarStageInputForm, SidecarStageOutputForm,
    SidecarStagePlanParams, SidecarUnwrapOutputForm, SidecarVerificationCarrierForm,
    SidecarWrapOutputForm, ValidatedSidecarGateForm,
};
use super::interface_error::InternalUnitCheckReturn;

fn check_wrap_context_matches_plan(
    ctx: DerivationContextForm,
    posture: DeploymentAuthorityPosture,
    credential_form: CredentialForm,
    wrap_suite: SidecarWrapSuiteIdentifier,
    counter_layout: CounterLayout,
    scheme: CommitmentSchemeId,
    disclosure: PlaintextRootDisclosureMode,
) -> InternalUnitCheckReturn {
    if ctx.authority_posture() != posture
        || ctx.credential_form() != credential_form
        || ctx.wrap_suite() != Some(wrap_suite)
        || ctx.counter_layout() != Some(counter_layout)
        || ctx.deployment_commitment_scheme() != Some(scheme)
        || ctx.plaintext_disclosure_mode() != Some(disclosure)
    {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::WrapContext,
                right_slot: SidecarInputSlot::PlanParameters,
            },
        );
    }
    Ok(())
}

impl SidecarStagePlanParams {
    /// Deterministically resolves [`SidecarStageOutputForm`] from `self` and `input_form` alone without reading runtime payload values.
    pub fn resolve_output_form(
        self,
        input_form: SidecarStageInputForm,
    ) -> SidecarResolveOutputFormReturn {
        if self.operation_kind() != input_form.operation_kind() {
            return Err(SidecarStageDeclarationError::OperationKindMismatch {
                expected_operation: self.operation_kind(),
                actual_operation: input_form.operation_kind(),
            });
        }
        let validated_plan = self.validate()?;
        let validated_input = input_form.validate()?;

        match (validated_plan, validated_input) {
            (Self::WrapPieceGroupKey(plan), SidecarStageInputForm::WrapPieceGroupKey(inp)) => {
                check_wrap_context_matches_plan(
                    inp.wrap_context_form,
                    plan.authority_posture,
                    plan.credential_form,
                    plan.wrap_suite,
                    plan.counter_layout,
                    plan.deployment_commitment_scheme,
                    plan.plaintext_disclosure_mode,
                )?;
                if inp.encapsulated_key_slot.custody_mode != plan.encapsulated_key_custody {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::EncapsulatedKey,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.piece_group_key_slot.custody_mode != plan.piece_group_key_custody {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::PieceGroupKey,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                let wrapped_piece_group_key_form = WrappedPieceGroupKeyFormDescriptor::resolve(
                    plan.wrap_suite,
                    plan.counter_layout,
                );
                let sidecar_entry_form =
                    SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
                        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
                Ok(SidecarStageOutputForm::WrapPieceGroupKey(
                    SidecarWrapOutputForm {
                        wrapped_piece_group_key_form,
                        sidecar_entry_form,
                    },
                ))
            }
            (Self::UnwrapPieceGroupKey(plan), SidecarStageInputForm::UnwrapPieceGroupKey(inp)) => {
                check_wrap_context_matches_plan(
                    inp.wrap_context_form,
                    plan.authority_posture,
                    plan.credential_form,
                    plan.wrap_suite,
                    plan.counter_layout,
                    plan.deployment_commitment_scheme,
                    plan.plaintext_disclosure_mode,
                )?;
                if inp.encapsulated_key_slot.custody_mode != plan.encapsulated_key_custody {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::EncapsulatedKey,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.unwrap_source_slot.source_kind() != plan.unwrap_source_kind {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::UnwrapSource,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                Ok(SidecarStageOutputForm::UnwrapPieceGroupKey(
                    SidecarUnwrapOutputForm {
                        emitted_piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                            counter_layout: plan.counter_layout,
                            custody_mode: plan.emitted_piece_group_key_custody,
                        },
                    },
                ))
            }
            (Self::BuildHeaderSidecar(plan), SidecarStageInputForm::BuildHeaderSidecar(inp)) => {
                check_wrap_context_matches_plan(
                    inp.wrap_context_form,
                    plan.authority_posture,
                    plan.credential_form,
                    plan.wrap_suite,
                    plan.counter_layout,
                    plan.deployment_commitment_scheme,
                    plan.plaintext_disclosure_mode,
                )?;
                if inp.piece_geometry_form.wire_encoding() != plan.geometry_wire_encoding
                    || inp.piece_geometry_form.extent_width() != plan.extent_wire_width
                {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::PieceGeometry,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.ciphertext_root_form.codec_kind() != plan.merkle_codec_kind {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::CiphertextRoot,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.build_source_slot.source_mode() != plan.build_source_mode {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::PieceGroupKey,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if let SidecarBuildSourceSlotForm::EncapsulateAndWrap {
                    piece_group_key_slot,
                } = inp.build_source_slot
                {
                    if piece_group_key_slot.custody_mode != plan.piece_group_key_custody {
                        return Err(
                            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                                left_slot: SidecarInputSlot::PieceGroupKey,
                                right_slot: SidecarInputSlot::PlanParameters,
                            },
                        );
                    }
                    if inp
                        .kem_encapsulation_context_form
                        .map(DerivationContextForm::role)
                        != Some(plan.capsule_derivation_mode.derivation_role())
                    {
                        return Err(
                            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                                left_slot: SidecarInputSlot::KemEncapsulationContext,
                                right_slot: SidecarInputSlot::PlanParameters,
                            },
                        );
                    }
                }
                let entry_form =
                    SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
                        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
                let bundle_form = HeaderSidecarBundleForm {
                    authority_posture: plan.authority_posture,
                    entry_form,
                    piece_geometry_form: inp.piece_geometry_form,
                    deployment_commitment_scheme: plan.deployment_commitment_scheme,
                    merkle_codec_kind: plan.merkle_codec_kind,
                    plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
                }
                .validate()?;
                Ok(SidecarStageOutputForm::BuildHeaderSidecar(bundle_form))
            }
            (
                Self::ValidateManifestAndSidecar(plan),
                SidecarStageInputForm::ValidateManifestAndSidecar(inp),
            ) => {
                if inp.hash_card_form != plan.hash_card_form {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::HashCard,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                let expected_rel = match plan.release_admission_policy {
                    SidecarReleaseAdmissionPolicy::EnforceReleaseSet(rf) => Some(rf),
                    SidecarReleaseAdmissionPolicy::StandaloneStatement => None,
                };
                if inp.release_compatibility_set_form != expected_rel {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::ReleaseCompatibilitySet,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.parameter_set_form.credential_form() != plan.credential_form {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::ParameterSet,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.piece_geometry_form.counter_layout() != plan.counter_layout
                    || inp.piece_geometry_form.wire_encoding() != plan.geometry_wire_encoding
                    || inp.piece_geometry_form.extent_width() != plan.extent_wire_width
                {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::PieceGeometry,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                let expected_sidecar_root = MerkleRootForm::Sidecar {
                    scheme_id: plan.deployment_commitment_scheme,
                    codec_kind: plan.merkle_codec_kind,
                };
                if inp.sidecar_root_form != expected_sidecar_root {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::SidecarRoot,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.locator_set_kind != plan.locator_set_kind
                    || inp.swarm_codec_kind != plan.swarm_codec_kind
                {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::SidecarLocator,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                if inp.verification_carrier_form.target_scope() != plan.target_scope {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::VerificationCarrier,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                let entry_form =
                    SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
                        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
                let carrier_matches = match inp.verification_carrier_form {
                    SidecarVerificationCarrierForm::FullBundle(bf) => {
                        bf.entry_form == entry_form
                            && bf.plaintext_disclosure_mode == plan.plaintext_disclosure_mode
                    }
                    SidecarVerificationCarrierForm::VerifiedGroupSlice {
                        entry_form: ef, ..
                    } => ef == entry_form,
                };
                if !carrier_matches {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::VerificationCarrier,
                            right_slot: SidecarInputSlot::PlanParameters,
                        },
                    );
                }
                let gate_form = ValidatedSidecarGateForm {
                    hash_card_form: plan.hash_card_form,
                    release_admission_policy: plan.release_admission_policy,
                    entry_form,
                    piece_geometry_form: inp.piece_geometry_form,
                    deployment_commitment_scheme: plan.deployment_commitment_scheme,
                    merkle_codec_kind: plan.merkle_codec_kind,
                    swarm_codec_kind: plan.swarm_codec_kind,
                    plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
                    locator_set_kind: plan.locator_set_kind,
                    target_scope: plan.target_scope,
                }
                .validate()?;
                Ok(SidecarStageOutputForm::ValidateManifestAndSidecar(
                    gate_form,
                ))
            }
            (
                Self::WrapPieceGroupKey(_),
                SidecarStageInputForm::UnwrapPieceGroupKey(_)
                | SidecarStageInputForm::BuildHeaderSidecar(_)
                | SidecarStageInputForm::ValidateManifestAndSidecar(_),
            )
            | (
                Self::UnwrapPieceGroupKey(_),
                SidecarStageInputForm::WrapPieceGroupKey(_)
                | SidecarStageInputForm::BuildHeaderSidecar(_)
                | SidecarStageInputForm::ValidateManifestAndSidecar(_),
            )
            | (
                Self::BuildHeaderSidecar(_),
                SidecarStageInputForm::WrapPieceGroupKey(_)
                | SidecarStageInputForm::UnwrapPieceGroupKey(_)
                | SidecarStageInputForm::ValidateManifestAndSidecar(_),
            )
            | (
                Self::ValidateManifestAndSidecar(_),
                SidecarStageInputForm::WrapPieceGroupKey(_)
                | SidecarStageInputForm::UnwrapPieceGroupKey(_)
                | SidecarStageInputForm::BuildHeaderSidecar(_),
            ) => Err(SidecarStageDeclarationError::OperationKindMismatch {
                expected_operation: validated_plan.operation_kind(),
                actual_operation: validated_input.operation_kind(),
            }),
        }
    }
}
