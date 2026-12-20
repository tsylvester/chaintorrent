//! Checked planned-geometry, canonical sidecar object / Bao outboard ceiling checks, and memory-only secret / single-use custody projections for [`super::accept_sidecar_stage_forms`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    BLS12_381_SIDECAR_ENTRY_ENCODED_BYTES, BN254_SIDECAR_ENTRY_ENCODED_BYTES,
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    MAX_OUTBOARD_PAYLOAD_BYTES, PlaintextRootDisclosureMode, VERIFICATION_SECRET_BYTE_LENGTH,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, ExtentWireWidth, GroupIndex,
    GroupIndexConstructorParams, PieceGeometry, PieceGeometryConstructorParams, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams, ResolveGroupSpanParams,
};

use crate::declaration::{
    KeyCustodyLifecycleMode, MAX_SIDECAR_SWARM_OBJECT_BYTES, SIDECAR_ENTRY_LENGTH_PREFIX_BYTES,
    SIDECAR_OBJECT_HEADER_FIXED_BYTES, SidecarBuildSourceSlotForm, SidecarInputSlot,
    SidecarStageInputForm, SidecarStageMemberDeclaration, SidecarStageOperationKind,
    SidecarStagePlanParams, SidecarValidationTargetScope,
};

use super::interface::{
    MIN_ALTERNATIVE_D_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES,
    MIN_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES,
    MIN_C12_MP_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES, MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES,
    SidecarGeometryPlanPolicy, SidecarMemoryOnlySecretSlotBinding, SidecarSingleUseInputBinding,
    SidecarStageCompositionRefusal,
};
use super::validation::PlanContext;

pub(super) struct ProjectedCustodyBindings {
    pub(super) memory_only_secret_inputs: BTreeSet<SidecarMemoryOnlySecretSlotBinding>,
    pub(super) emitted_memory_only_secret_form: Option<SecretFormDescriptor>,
    pub(super) single_use_input_bindings: BTreeSet<SidecarSingleUseInputBinding>,
    pub(super) emitted_single_use_output_form: Option<SingleUseFormDescriptor>,
}

const fn min_entry_encoded_bytes(credential_form: CredentialForm) -> usize {
    match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES
        }
        CredentialForm::AlternativeDDualEntitlement => {
            MIN_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement => BLS12_381_SIDECAR_ENTRY_ENCODED_BYTES,
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            BN254_SIDECAR_ENTRY_ENCODED_BYTES
        }
    }
}

const fn min_keyed_entry_encoded_bytes(credential_form: CredentialForm) -> Option<usize> {
    match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            Some(MIN_C12_MP_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES)
        }
        CredentialForm::AlternativeDDualEntitlement => {
            Some(MIN_ALTERNATIVE_D_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES)
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => None,
    }
}

pub(super) fn validate_geometry_policy(
    geometry_policy: SidecarGeometryPlanPolicy,
    declaration: &SidecarStageMemberDeclaration,
    ctx: &PlanContext,
) -> Result<Option<u64>, SidecarStageCompositionRefusal> {
    let bounds = match geometry_policy {
        SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly => return Ok(None),
        SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(b) => b,
    };

    let expects_target_group = match ctx.operation_kind {
        SidecarStageOperationKind::WrapPieceGroupKey
        | SidecarStageOperationKind::UnwrapPieceGroupKey => true,
        SidecarStageOperationKind::BuildHeaderSidecar => false,
        SidecarStageOperationKind::ValidateManifestAndSidecar => match ctx.target_scope {
            Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice) => true,
            Some(SidecarValidationTargetScope::FullSidecarBundle) | None => false,
        },
    };
    if bounds.target_group_index.is_some() != expects_target_group {
        return Err(
            SidecarStageCompositionRefusal::TargetGroupIndexPresenceMismatch {
                operation: ctx.operation_kind,
                has_target_group_index: bounds.target_group_index.is_some(),
            },
        );
    }

    let requires_uint64_extent = match ctx.extent_wire_width {
        Some(ExtentWireWidth::SixtyFour) => true,
        Some(ExtentWireWidth::TwoFiftySix) | None => false,
    };
    if requires_uint64_extent && u64::try_from(bounds.total_extent_bytes).is_err() {
        return Err(
            SidecarStageCompositionRefusal::PlannedExtentExceedsUint64WireWidth {
                total_extent_bytes: bounds.total_extent_bytes,
            },
        );
    }

    let piece_size = PieceSize::try_new(PieceSizeConstructorParams {
        bytes: bounds.piece_size_bytes,
    })
    .map_err(SidecarStageCompositionRefusal::PieceGeometry)?;
    let piece_group_size = PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
        bytes: bounds.piece_group_size_bytes,
    })
    .map_err(SidecarStageCompositionRefusal::PieceGeometry)?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: ctx.counter_layout,
        total_bytes: bounds.total_extent_bytes,
    })
    .map_err(SidecarStageCompositionRefusal::PieceGeometry)?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(SidecarStageCompositionRefusal::PieceGeometry)?;

    if let Some(raw_group_index) = bounds.target_group_index {
        let group_index = GroupIndex::try_new(GroupIndexConstructorParams {
            index: raw_group_index,
        })
        .map_err(SidecarStageCompositionRefusal::PieceGeometry)?;
        let _span = geometry
            .resolve_group(ResolveGroupSpanParams { group_index })
            .map_err(SidecarStageCompositionRefusal::PieceGeometry)?;
    }

    let is_full_bundle_operation = match ctx.operation_kind {
        SidecarStageOperationKind::BuildHeaderSidecar => true,
        SidecarStageOperationKind::ValidateManifestAndSidecar => match ctx.target_scope {
            Some(SidecarValidationTargetScope::FullSidecarBundle) => true,
            Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice) | None => false,
        },
        SidecarStageOperationKind::WrapPieceGroupKey
        | SidecarStageOperationKind::UnwrapPieceGroupKey => false,
    };

    let planned_groups = geometry.group_count();
    if is_full_bundle_operation {
        let member_max_groups = declaration.max_groups_per_build();
        let group_count_usize = match usize::try_from(planned_groups) {
            Ok(count) if count <= member_max_groups => count,
            Ok(_) | Err(_) => {
                return Err(
                    SidecarStageCompositionRefusal::PlannedGroupCountExceedsMemberCeiling {
                        planned_groups,
                        member_max_groups,
                    },
                );
            }
        };

        let per_entry_bytes = SIDECAR_ENTRY_LENGTH_PREFIX_BYTES
            .checked_add(min_entry_encoded_bytes(ctx.credential_form));
        let entries_bytes = per_entry_bytes.and_then(|width| group_count_usize.checked_mul(width));
        let base_bytes =
            entries_bytes.and_then(|total| SIDECAR_OBJECT_HEADER_FIXED_BYTES.checked_add(total));
        let min_canonical_bytes = match ctx.plaintext_disclosure_mode {
            PlaintextRootDisclosureMode::Keyed => {
                let keyed_framed = min_keyed_entry_encoded_bytes(ctx.credential_form)
                    .and_then(|k| SIDECAR_ENTRY_LENGTH_PREFIX_BYTES.checked_add(k));
                base_bytes.and_then(|b| keyed_framed.and_then(|k| b.checked_add(k)))
            }
            PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent => base_bytes,
        };
        let min_canonical_bytes_val = match min_canonical_bytes {
            Some(bytes) if bytes <= MAX_SIDECAR_SWARM_OBJECT_BYTES => bytes,
            Some(bytes) => {
                return Err(
                    SidecarStageCompositionRefusal::PlannedSidecarObjectExceedsByteCeiling {
                        planned_groups,
                        min_canonical_bytes: Some(bytes),
                        max_object_bytes: MAX_SIDECAR_SWARM_OBJECT_BYTES,
                    },
                );
            }
            None => {
                return Err(
                    SidecarStageCompositionRefusal::PlannedSidecarObjectExceedsByteCeiling {
                        planned_groups,
                        min_canonical_bytes: None,
                        max_object_bytes: MAX_SIDECAR_SWARM_OBJECT_BYTES,
                    },
                );
            }
        };

        let min_outboard_bytes =
            u64::try_from(min_canonical_bytes_val)
                .ok()
                .and_then(|bytes_u64| {
                    ctx.deployment_commitment_scheme
                        .expected_outboard_byte_length(bytes_u64)
                });
        match min_outboard_bytes {
            Some(outboard_bytes) if outboard_bytes <= MAX_OUTBOARD_PAYLOAD_BYTES => {}
            Some(outboard_bytes) => {
                return Err(
                    SidecarStageCompositionRefusal::PlannedSidecarOutboardExceedsByteCeiling {
                        planned_groups,
                        min_outboard_bytes: Some(outboard_bytes),
                        max_outboard_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
                    },
                );
            }
            None => {
                return Err(
                    SidecarStageCompositionRefusal::PlannedSidecarOutboardExceedsByteCeiling {
                        planned_groups,
                        min_outboard_bytes: None,
                        max_outboard_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
                    },
                );
            }
        }
    }

    Ok(Some(planned_groups))
}

fn insert_memory_only_secret(
    set: &mut BTreeSet<SidecarMemoryOnlySecretSlotBinding>,
    slot: SidecarInputSlot,
    secret_form: SecretFormDescriptor,
) {
    match secret_form.custody_class() {
        SecretCustodyClass::MemoryOnly => {
            set.insert(SidecarMemoryOnlySecretSlotBinding { slot, secret_form });
        }
        SecretCustodyClass::CustodyProtected => {}
    }
}

const fn is_single_use_custody(mode: KeyCustodyLifecycleMode) -> bool {
    match mode {
        KeyCustodyLifecycleMode::MultiUseInMemory => false,
        KeyCustodyLifecycleMode::SingleUseMoveOnly => true,
    }
}

pub(super) fn project_custody_bindings(
    plan: SidecarStagePlanParams,
    input_form: SidecarStageInputForm,
) -> ProjectedCustodyBindings {
    let mut memory_only_secret_inputs = BTreeSet::new();
    let mut emitted_memory_only_secret_form = None;
    let mut single_use_input_bindings = BTreeSet::new();
    let mut emitted_single_use_output_form = None;

    match (plan, input_form) {
        (
            SidecarStagePlanParams::WrapPieceGroupKey(p),
            SidecarStageInputForm::WrapPieceGroupKey(_),
        ) => {
            let encap_secret = SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: EncapsulatedKeyFormDescriptor::from_credential_form(
                    p.credential_form,
                )
                .key_byte_length(),
            };
            let pgk_secret = SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: PieceGroupKeyFormDescriptor::from_counter_layout(
                    p.counter_layout,
                )
                .key_byte_length(),
            };
            insert_memory_only_secret(
                &mut memory_only_secret_inputs,
                SidecarInputSlot::EncapsulatedKey,
                encap_secret,
            );
            insert_memory_only_secret(
                &mut memory_only_secret_inputs,
                SidecarInputSlot::PieceGroupKey,
                pgk_secret,
            );
            if is_single_use_custody(p.encapsulated_key_custody) {
                single_use_input_bindings.insert(SidecarSingleUseInputBinding {
                    slot: SidecarInputSlot::EncapsulatedKey,
                    single_use_form: p
                        .credential_form
                        .identity_scope()
                        .to_single_use_form_descriptor(encap_secret),
                });
            }
            if is_single_use_custody(p.piece_group_key_custody) {
                single_use_input_bindings.insert(SidecarSingleUseInputBinding {
                    slot: SidecarInputSlot::PieceGroupKey,
                    single_use_form: SingleUseFormDescriptor::Unscoped {
                        secret_form: pgk_secret,
                    },
                });
            }
        }
        (
            SidecarStagePlanParams::UnwrapPieceGroupKey(p),
            SidecarStageInputForm::UnwrapPieceGroupKey(_),
        ) => {
            let encap_secret = SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: EncapsulatedKeyFormDescriptor::from_credential_form(
                    p.credential_form,
                )
                .key_byte_length(),
            };
            let pgk_secret = SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: PieceGroupKeyFormDescriptor::from_counter_layout(
                    p.counter_layout,
                )
                .key_byte_length(),
            };
            insert_memory_only_secret(
                &mut memory_only_secret_inputs,
                SidecarInputSlot::EncapsulatedKey,
                encap_secret,
            );
            if is_single_use_custody(p.encapsulated_key_custody) {
                single_use_input_bindings.insert(SidecarSingleUseInputBinding {
                    slot: SidecarInputSlot::EncapsulatedKey,
                    single_use_form: p
                        .credential_form
                        .identity_scope()
                        .to_single_use_form_descriptor(encap_secret),
                });
            }
            match pgk_secret.custody_class() {
                SecretCustodyClass::MemoryOnly => {
                    emitted_memory_only_secret_form = Some(pgk_secret);
                }
                SecretCustodyClass::CustodyProtected => {}
            }
            if is_single_use_custody(p.emitted_piece_group_key_custody) {
                emitted_single_use_output_form = Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: pgk_secret,
                });
            }
        }
        (
            SidecarStagePlanParams::BuildHeaderSidecar(p),
            SidecarStageInputForm::BuildHeaderSidecar(inp),
        ) => {
            match inp.build_source_slot {
                SidecarBuildSourceSlotForm::EncapsulateAndWrap {
                    piece_group_key_slot,
                } => {
                    let pgk_secret = SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: piece_group_key_slot
                            .piece_group_key_form()
                            .key_byte_length(),
                    };
                    insert_memory_only_secret(
                        &mut memory_only_secret_inputs,
                        SidecarInputSlot::PieceGroupKey,
                        pgk_secret,
                    );
                    if is_single_use_custody(piece_group_key_slot.custody_mode) {
                        single_use_input_bindings.insert(SidecarSingleUseInputBinding {
                            slot: SidecarInputSlot::PieceGroupKey,
                            single_use_form: SingleUseFormDescriptor::Unscoped {
                                secret_form: pgk_secret,
                            },
                        });
                    }
                }
                SidecarBuildSourceSlotForm::PreWrappedEntries { .. } => {}
            }
            match p.plaintext_disclosure_mode {
                PlaintextRootDisclosureMode::Keyed => {
                    insert_memory_only_secret(
                        &mut memory_only_secret_inputs,
                        SidecarInputSlot::KeyedVerificationSecret,
                        SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                        },
                    );
                }
                PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent => {}
            }
            if is_single_use_custody(inp.deployment_id_custody) {
                single_use_input_bindings.insert(SidecarSingleUseInputBinding {
                    slot: SidecarInputSlot::DeploymentIdentity,
                    single_use_form: inp.deployment_id_form.single_use_form_descriptor(),
                });
            }
        }
        (
            SidecarStagePlanParams::ValidateManifestAndSidecar(_),
            SidecarStageInputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStagePlanParams::WrapPieceGroupKey(_),
            SidecarStageInputForm::UnwrapPieceGroupKey(_)
            | SidecarStageInputForm::BuildHeaderSidecar(_)
            | SidecarStageInputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStagePlanParams::UnwrapPieceGroupKey(_),
            SidecarStageInputForm::WrapPieceGroupKey(_)
            | SidecarStageInputForm::BuildHeaderSidecar(_)
            | SidecarStageInputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStagePlanParams::BuildHeaderSidecar(_),
            SidecarStageInputForm::WrapPieceGroupKey(_)
            | SidecarStageInputForm::UnwrapPieceGroupKey(_)
            | SidecarStageInputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStagePlanParams::ValidateManifestAndSidecar(_),
            SidecarStageInputForm::WrapPieceGroupKey(_)
            | SidecarStageInputForm::UnwrapPieceGroupKey(_)
            | SidecarStageInputForm::BuildHeaderSidecar(_),
        ) => {}
    }

    ProjectedCustodyBindings {
        memory_only_secret_inputs,
        emitted_memory_only_secret_form,
        single_use_input_bindings,
        emitted_single_use_output_form,
    }
}
