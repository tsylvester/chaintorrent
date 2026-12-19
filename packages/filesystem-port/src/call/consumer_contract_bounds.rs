//! Unaccepted closed form-descriptor refusal probes, at-declared-bound acceptance probes, and just-outside-declared-bound refusal probes for [`super::run_filesystem_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root,
    build_merkle_root_product,
};

use crate::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_stage_plan_params,
    build_staging_temp_key_descriptor,
};
use crate::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemSingleUseToken, FilesystemTargetPath,
    FilesystemTargetPathParams, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayload, FilesystemWritePayloadParams,
};

use super::contract_shared::{
    deterministic_call_payload, duplicate_fresh_input, snapshot_expected_recovery_from_fresh,
};
use super::interface::FilesystemContractCheckKind;
use super::interface_contract::ConsumerRefusalProbe;

pub(super) fn make_paired_fresh_refusal_probe(
    seed: [u8; 32],
    sequence_tag: &mut u64,
    check_kind: FilesystemContractCheckKind,
    probe_plan: FilesystemStagePlanParams,
    reported_plan: FilesystemStagePlanParams,
    fresh_prototype: &FilesystemFreshInput,
) -> ConsumerRefusalProbe {
    let call_fresh = duplicate_fresh_input(fresh_prototype);
    let direct_fresh = duplicate_fresh_input(fresh_prototype);
    let expected_call_recovery = snapshot_expected_recovery_from_fresh(&call_fresh);
    let expected_direct_recovery = snapshot_expected_recovery_from_fresh(&direct_fresh);

    let call_tag = *sequence_tag;
    *sequence_tag = sequence_tag.saturating_add(1);
    let direct_tag = *sequence_tag;
    *sequence_tag = sequence_tag.saturating_add(1);

    let call_payload = deterministic_call_payload(
        seed,
        probe_plan,
        call_tag,
        FilesystemInvocationEnvelope::Fresh(call_fresh),
    );
    let direct_payload = deterministic_call_payload(
        seed,
        probe_plan,
        direct_tag,
        FilesystemInvocationEnvelope::Fresh(direct_fresh),
    );
    ConsumerRefusalProbe {
        check_kind,
        probe_plan,
        reported_plan,
        call_payload,
        direct_payload,
        expected_call_recovery,
        expected_direct_recovery,
    }
}

pub(super) fn build_unaccepted_descriptor_probes(
    seed: [u8; 32],
    sequence_tag: &mut u64,
    declaration: &FilesystemDeclaration,
    plan_params: FilesystemStagePlanParams,
    base_fresh: &FilesystemFreshInput,
) -> Vec<ConsumerRefusalProbe> {
    let mut probes = Vec::new();
    let check_kind = FilesystemContractCheckKind::UnacceptedDescriptorRefusal;
    let slots = plan_params.expected_input_forms();

    // 1. Unaccepted PrincipalPermissionFormDescriptor variants (`SI-05`).
    for candidate_perm in PrincipalPermissionFormDescriptor::ALL {
        if candidate_perm != slots.principal_permission_form() {
            let mut parts = duplicate_fresh_input(base_fresh).into_parts();
            parts.principal_permission = candidate_perm;
            let mutated = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                directive: parts.directive,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                optional_write_payload: parts.optional_write_payload,
                optional_single_use_token: parts.optional_single_use_token,
                optional_merkle_root: parts.optional_merkle_root,
            })
            .expect("permission-mutated fresh input constructs cleanly");
            probes.push(make_paired_fresh_refusal_probe(
                seed,
                sequence_tag,
                check_kind,
                plan_params,
                plan_params,
                &mutated,
            ));
        }
    }

    // 2. Unaccepted FilesystemHolderScope variants (`SI-05`).
    for scope in FilesystemHolderScope::ALL {
        if scope != declaration.holder_scope() {
            let foreign_plan = build_filesystem_stage_plan_params(
                crate::declaration::FilesystemStagePlanParamsOverrides {
                    holder_scope: Some(scope),
                    operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
                    ..Default::default()
                },
            );
            let foreign_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                spec: FilesystemTargetPathSpec::RootDirectory {
                    holder_scope: scope,
                    includes_same_volume_staging_dir: true,
                },
            })
            .expect("foreign RootDirectory target path is valid");
            let mut parts = duplicate_fresh_input(base_fresh).into_parts();
            parts.directive = FilesystemFreshOperationDirective::EnsureDirectory;
            parts.target_path = foreign_target;
            parts.principal_permission = PrincipalPermissionFormDescriptor::DirectoryExclusive;
            let foreign_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                directive: parts.directive,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                optional_write_payload: parts.optional_write_payload,
                optional_single_use_token: parts.optional_single_use_token,
                optional_merkle_root: None,
            })
            .expect("foreign scope fresh input constructs cleanly");
            probes.push(make_paired_fresh_refusal_probe(
                seed,
                sequence_tag,
                check_kind,
                foreign_plan,
                plan_params,
                &foreign_fresh,
            ));
        }
    }

    // 3. Unaccepted FilesystemOperationKind directives / unadmitted operations.
    for op in FilesystemOperationKind::ALL {
        if op != plan_params.operation_kind() {
            let mut parts = duplicate_fresh_input(base_fresh).into_parts();
            parts.directive = match op {
                FilesystemOperationKind::EnsureScopedDirectory => {
                    FilesystemFreshOperationDirective::EnsureDirectory
                }
                FilesystemOperationKind::ReadCommittedEntry => {
                    FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy:
                            crate::port::FilesystemMissingEntryPolicy::ReportAbsent,
                        optional_expected_secret_form: None,
                    }
                }
                FilesystemOperationKind::AtomicTempThenRenameWrite => {
                    FilesystemFreshOperationDirective::AtomicWrite
                }
                FilesystemOperationKind::FinalizeProvisionalWrite => {
                    FilesystemFreshOperationDirective::FinalizeProvisional {
                        provisional_staging_key: build_staging_temp_key_descriptor(
                            Default::default(),
                        ),
                    }
                }
                FilesystemOperationKind::CompensateProvisionalWrite => {
                    FilesystemFreshOperationDirective::CompensateProvisional {
                        provisional_staging_key: build_staging_temp_key_descriptor(
                            Default::default(),
                        ),
                        rollback_mode:
                            crate::port::CompensableRollbackMode::RemoveNewlyCreatedTarget,
                    }
                }
                FilesystemOperationKind::RemoveScopedEntry => {
                    FilesystemFreshOperationDirective::RemoveEntry
                }
            };
            let mutated = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                directive: parts.directive,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                optional_write_payload: parts.optional_write_payload,
                optional_single_use_token: parts.optional_single_use_token,
                optional_merkle_root: parts.optional_merkle_root,
            })
            .expect("directive-mutated fresh input constructs cleanly");
            probes.push(make_paired_fresh_refusal_probe(
                seed,
                sequence_tag,
                check_kind,
                plan_params,
                plan_params,
                &mutated,
            ));
        }
    }

    // 4. Unaccepted FilesystemPathFormDescriptor variant on the same holder scope.
    let alt_path = match slots.target_path_form() {
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir,
        } => FilesystemTargetPath::try_new(FilesystemTargetPathParams {
            spec: FilesystemTargetPathSpec::RootDirectory {
                holder_scope,
                includes_same_volume_staging_dir: !includes_same_volume_staging_dir,
            },
        })
        .expect("flipped RootDirectory target path is valid"),
        FilesystemPathFormDescriptor::NamedRelativeEntry { holder_scope, .. }
        | FilesystemPathFormDescriptor::IdentityPartitioned { holder_scope, .. }
        | FilesystemPathFormDescriptor::ContentAddressedMerkle { holder_scope, .. }
        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { holder_scope, .. } => {
            FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                spec: FilesystemTargetPathSpec::RootDirectory {
                    holder_scope,
                    includes_same_volume_staging_dir: false,
                },
            })
            .expect("RootDirectory target path is valid")
        }
    };
    {
        let mut parts = duplicate_fresh_input(base_fresh).into_parts();
        parts.target_path = alt_path;
        let mutated = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
            directive: parts.directive,
            target_path: parts.target_path,
            principal_permission: parts.principal_permission,
            optional_write_payload: parts.optional_write_payload,
            optional_single_use_token: parts.optional_single_use_token,
            optional_merkle_root: parts.optional_merkle_root,
        })
        .expect("path-mutated fresh input constructs cleanly");
        probes.push(make_paired_fresh_refusal_probe(
            seed,
            sequence_tag,
            check_kind,
            plan_params,
            plan_params,
            &mutated,
        ));
    }

    // 5. SecretCustodyClass::MemoryOnly SingleUseWrapper refusal + move recovery.
    {
        let mem_secret_form = SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 16,
        };
        let mem_su_form = SingleUseFormDescriptor::Unscoped {
            secret_form: mem_secret_form,
        };
        let mem_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(mem_secret_form),
            secret_bytes: Some(vec![0xE1_u8; 16]),
        });
        let mem_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(mem_su_form),
            material: Some(SingleUseMaterial::Secret(mem_secret)),
        });
        let mut parts = duplicate_fresh_input(base_fresh).into_parts();
        parts.optional_single_use_token = Some(FilesystemSingleUseToken::Wrapper(mem_wrapper));
        let mutated = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
            directive: parts.directive,
            target_path: parts.target_path,
            principal_permission: parts.principal_permission,
            optional_write_payload: parts.optional_write_payload,
            optional_single_use_token: parts.optional_single_use_token,
            optional_merkle_root: parts.optional_merkle_root,
        })
        .expect("MemoryOnly single-use token wraps in FilesystemFreshInput");
        probes.push(make_paired_fresh_refusal_probe(
            seed,
            sequence_tag,
            check_kind,
            plan_params,
            plan_params,
            &mutated,
        ));
    }

    // 6. SecretCustodyClass::MemoryOnly write payload refusal + move recovery, plus mismatched AtomicWriteFormDescriptor / SingleUseFormDescriptor / MerkleRootForm slots.
    {
        let fallback_write_form = slots
            .atomic_write_form()
            .unwrap_or_else(|| build_atomic_write_form_descriptor(Default::default()));
        let mem_write_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 16,
            }),
            secret_bytes: Some(vec![0xE2_u8; 16]),
        });
        let mem_write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
            write_form: fallback_write_form,
            content: FilesystemWriteContent::CustodyProtectedSecret(mem_write_secret),
        })
        .expect("MemoryOnly SecretWrapper wraps in FilesystemWritePayload for refusal testing");
        let mut parts = duplicate_fresh_input(base_fresh).into_parts();
        parts.optional_write_payload = Some(mem_write_payload);
        let mutated = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
            directive: parts.directive,
            target_path: parts.target_path,
            principal_permission: parts.principal_permission,
            optional_write_payload: parts.optional_write_payload,
            optional_single_use_token: parts.optional_single_use_token,
            optional_merkle_root: parts.optional_merkle_root,
        })
        .expect("MemoryOnly write payload wraps in FilesystemFreshInput");
        probes.push(make_paired_fresh_refusal_probe(
            seed,
            sequence_tag,
            check_kind,
            plan_params,
            plan_params,
            &mutated,
        ));
    }

    // Mismatched SingleUseFormDescriptor slot.
    {
        let alt_len = slots
            .single_use_input_form()
            .map_or(16_usize, |su| su.declared_byte_length().saturating_add(1));
        let alt_su_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: alt_len,
        };
        let alt_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(alt_su_form),
            material: Some(SingleUseMaterial::Public(vec![0xE3_u8; alt_len])),
        });
        let mut parts = duplicate_fresh_input(base_fresh).into_parts();
        parts.optional_single_use_token = Some(FilesystemSingleUseToken::Wrapper(alt_wrapper));
        let mutated = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
            directive: parts.directive,
            target_path: parts.target_path,
            principal_permission: parts.principal_permission,
            optional_write_payload: parts.optional_write_payload,
            optional_single_use_token: parts.optional_single_use_token,
            optional_merkle_root: parts.optional_merkle_root,
        })
        .expect("mismatched SingleUseFormDescriptor wraps in FilesystemFreshInput");
        probes.push(make_paired_fresh_refusal_probe(
            seed,
            sequence_tag,
            check_kind,
            plan_params,
            plan_params,
            &mutated,
        ));
    }

    // Mismatched MerkleRootForm slot.
    {
        let bad_merkle_product = match slots.merkle_root_form() {
            Some(_) => build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: Some(MerkleRootView::PlaintextAbsent),
            }),
            None => {
                let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: Some([0xE4_u8; MERKLE_ROOT_BYTE_LENGTH]),
                });
                build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::ClaimSet {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: Some(MerkleRootView::ClaimSet { root }),
                })
            }
        };
        let mut parts = duplicate_fresh_input(base_fresh).into_parts();
        parts.optional_merkle_root = Some(bad_merkle_product);
        let mutated = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
            directive: parts.directive,
            target_path: parts.target_path,
            principal_permission: parts.principal_permission,
            optional_write_payload: parts.optional_write_payload,
            optional_single_use_token: parts.optional_single_use_token,
            optional_merkle_root: parts.optional_merkle_root,
        })
        .expect("mismatched MerkleRootForm wraps in FilesystemFreshInput");
        probes.push(make_paired_fresh_refusal_probe(
            seed,
            sequence_tag,
            check_kind,
            plan_params,
            plan_params,
            &mutated,
        ));
    }

    probes
}
