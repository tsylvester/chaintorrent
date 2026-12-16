//! Coverage-guided `libfuzzer-sys` fuzz target for `filesystem_port::declaration` untrusted boundary text/wire-code intakes, descriptor/plan/declaration validators, and seeded `proptest` generators (`SI-05`, `PR-04`).

#![no_main]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    ContentShardingLayout, DerivePlanFingerprintParams, FilesystemCrashRepetitionPolicy,
    FilesystemDeclaration, FilesystemDeclarationDomain, FilesystemDeclarationParams,
    FilesystemEffectDeclaration, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlot, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemPathFormDescriptor, FilesystemPathFormKind, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass, PayloadPersistenceKind,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, StagingTempKeyParams,
    arb_atomic_write_form_descriptor, arb_filesystem_declaration,
    arb_filesystem_finality_declaration, arb_filesystem_input_slot_forms,
    arb_filesystem_path_form_descriptor, arb_filesystem_stage_plan_params,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xF5_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(cell) = seed.get_mut(slot) {
            *cell ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn byte_at(data: &[u8], idx: usize) -> u8 {
    data.get(idx).copied().unwrap_or(0)
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    let mut buf = [0_u8; 8];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(8);
        buf[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    u64::from_le_bytes(buf)
}

macro_rules! check_closed_wire_codes {
    ($code:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(admitted) = $ty::try_from_wire_code($code) {
                assert_eq!(admitted.wire_code(), $code);
                assert_eq!($ty::try_from($code), Ok(admitted));
                assert_eq!($ty::try_from_name(admitted.name()), Ok(admitted));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(admitted) = $ty::try_from_name($text) {
                assert_eq!(admitted.name(), $text);
                assert_eq!($ty::try_from($text), Ok(admitted));
                assert_eq!($ty::try_from_wire_code(admitted.wire_code()), Ok(admitted));
            }
        )*
    };
}

fn exercise_identifier_intakes(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                FilesystemDeclarationDomain,
                FilesystemIdentifier,
                FilesystemHolderScope,
                FilesystemOperationKind,
                FilesystemPathFormKind,
                ContentShardingLayout,
                PrincipalPermissionFormDescriptor,
                PayloadPersistenceKind,
                AtomicTargetReplacementPolicy,
                FilesystemFinalityMode,
                FilesystemCrashRepetitionPolicy,
                CompensableActionKind,
                FilesystemInputSlot,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                FilesystemDeclarationDomain,
                FilesystemIdentifier,
                FilesystemHolderScope,
                FilesystemOperationKind,
                FilesystemPathFormKind,
                ContentShardingLayout,
                PrincipalPermissionFormDescriptor,
                PayloadPersistenceKind,
                AtomicTargetReplacementPolicy,
                FilesystemFinalityMode,
                FilesystemCrashRepetitionPolicy,
                CompensableActionKind,
                FilesystemInputSlot,
            ]
        );
    }
}

fn exercise_descriptor_and_plan_admissions(data: &[u8]) {
    let scope = select_from_slice(
        &FilesystemHolderScope::ALL,
        byte_at(data, 0),
        FilesystemHolderScope::ConfigurationStore,
    );
    let perm = select_from_slice(
        &PrincipalPermissionFormDescriptor::ALL,
        byte_at(data, 1),
        PrincipalPermissionFormDescriptor::FileReadWrite,
    );
    let op = select_from_slice(
        &FilesystemOperationKind::ALL,
        byte_at(data, 2),
        FilesystemOperationKind::ReadCommittedEntry,
    );
    let scope_kind = select_from_slice(
        &IdempotencyScopeKind::ALL,
        byte_at(data, 3),
        IdempotencyScopeKind::StageExecution,
    );
    let scheme = select_from_slice(
        &CommitmentSchemeId::ALL,
        byte_at(data, 4),
        CommitmentSchemeId::CtMerkle512_4kV1,
    );
    let role = select_from_slice(
        &MerkleObjectRole::ALL,
        byte_at(data, 5),
        MerkleObjectRole::Plaintext,
    );
    let layout = select_from_slice(
        &ContentShardingLayout::ALL,
        byte_at(data, 6),
        ContentShardingLayout::TwoPrefixLevels,
    );
    let depth = byte_at(data, 7);

    let candidate_path = match byte_at(data, 8).checked_rem(5).unwrap_or(0) {
        0 => FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: scope,
            includes_same_volume_staging_dir: byte_at(data, 9) & 1 == 1,
        },
        1 => FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: scope,
            max_relative_depth: depth,
        },
        2 => FilesystemPathFormDescriptor::IdentityPartitioned {
            holder_scope: scope,
            principal_form: select_from_slice(
                &PrincipalIdFormDescriptor::ALL,
                byte_at(data, 9),
                PrincipalIdFormDescriptor::EvmBytes20,
            ),
            optional_deployment_form: if byte_at(data, 10) & 1 == 1 {
                Some(DeploymentIdFormDescriptor::CanonicalBytes64)
            } else {
                None
            },
            max_relative_depth: depth,
        },
        3 => FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope: scope,
            object_role: role,
            commitment_scheme: scheme,
            sharding_layout: layout,
        },
        _ => FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope: scope,
            scope_kind,
        },
    };
    let _ = candidate_path.validate();

    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        ..Default::default()
    });
    let seq = u64_at(data, 8).max(1);
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(seq),
    });
    if let Ok(staging_desc) = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &key,
        fencing_token: token,
    }) {
        assert!(!staging_desc.staging_temp_file_name().contains('/'));
        assert!(!staging_desc.staging_temp_file_name().contains('\\'));
    }

    let persistence = if byte_at(data, 11) & 1 == 1 {
        PayloadPersistenceClass::CustodyProtectedSecret {
            secret_form: if byte_at(data, 12) & 1 == 1 {
                SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: usize::from(byte_at(data, 13)).max(1),
                }
            } else {
                SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                }
            },
        }
    } else {
        PayloadPersistenceClass::PublicOrAtRestCiphertext
    };
    let opt_su = if byte_at(data, 14) & 1 == 1 {
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: select_from_slice(
                &PublicSingleUseMaterialKind::ALL,
                byte_at(data, 15),
                PublicSingleUseMaterialKind::SignedIntent,
            ),
            declared_byte_length: usize::from(byte_at(data, 16)).max(1),
        })
    } else {
        None
    };
    let opt_merkle = if byte_at(data, 17) & 1 == 1 {
        Some(select_from_slice(
            &MerkleRootForm::ALL,
            byte_at(data, 18),
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ))
    } else {
        None
    };
    let write_res = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: scope,
        target_permission: perm,
        replacement_policy: select_from_slice(
            &AtomicTargetReplacementPolicy::ALL,
            byte_at(data, 19),
            AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        ),
        payload_persistence: persistence,
        optional_single_use_input: opt_su,
        required_merkle_root_form: opt_merkle,
        settled_output_custody: select_from_slice(
            &OutputSlotCustodyMode::ALL,
            byte_at(data, 20),
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        max_payload_bytes: u64_at(data, 16),
    });
    let opt_write = write_res.ok();

    let wiring_res = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
        finalizer_scope: scope_kind,
        finalizer_action: select_from_slice(
            &CompensableActionKind::ALL,
            byte_at(data, 21),
            CompensableActionKind::RetireProvisionalBackup,
        ),
        compensation_scope: select_from_slice(
            &IdempotencyScopeKind::ALL,
            byte_at(data, 22),
            IdempotencyScopeKind::SagaCompensation,
        ),
        compensation_action: select_from_slice(
            &CompensableActionKind::ALL,
            byte_at(data, 23),
            CompensableActionKind::RestoreSnapshotOrRemoveTarget,
        ),
    });
    let finality_res =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: select_from_slice(
                &FilesystemFinalityMode::ALL,
                byte_at(data, 24),
                FilesystemFinalityMode::Compensable,
            ),
            compensable_wiring: wiring_res.ok(),
            crash_repetition_policy: select_from_slice(
                &FilesystemCrashRepetitionPolicy::ALL,
                byte_at(data, 25),
                FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
            ),
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: byte_at(data, 26) & 1 == 1,
            refusal_can_follow_effect: byte_at(data, 27) & 1 == 1,
        });
    let opt_finality = finality_res.ok();

    if let Ok(slots) = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: candidate_path,
        principal_permission_form: perm,
        atomic_write_form: opt_write,
        single_use_input_form: opt_su,
        merkle_root_form: opt_merkle,
    }) {
        let effect = match opt_finality {
            Some(f) if byte_at(data, 28) & 1 == 1 => FilesystemEffectDeclaration::Irreversible(f),
            Some(_) | None => FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
        };
        if let Ok(plan) =
            FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
                holder_scope: scope,
                operation_kind: op,
                expected_input_forms: slots,
                effect_declaration: effect,
                admits_crash_repetition: byte_at(data, 29) & 1 == 1,
                max_io_bytes: u64_at(data, 24),
                call_deadline_millis: u64::from(byte_at(data, 30)).saturating_mul(1_000),
            })
        {
            let _ = FilesystemOutputFormDescriptor::from_admitted_stage(&plan);
            let _ = plan.derive_input_fingerprint(DerivePlanFingerprintParams {
                digest_key: data.get(..16).unwrap_or(data),
                public_context: data,
                secret_digests: &[],
            });
        }
    }

    let _ = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: scope,
        admitted_operations: BTreeSet::from([op]),
        admitted_path_forms: BTreeSet::from([candidate_path]),
        admitted_permission_forms: BTreeSet::from([perm]),
        admitted_atomic_write_forms: opt_write.into_iter().collect(),
        admitted_single_use_forms: opt_su.into_iter().collect(),
        admitted_finality_declarations: opt_finality.into_iter().collect(),
        max_supported_io_bytes: u64_at(data, 16),
        max_supported_deadline_millis: u64::from(byte_at(data, 31)).saturating_mul(1_000),
    });
}

fn exercise_seeded_strategies(data: &[u8]) {
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    if let Ok(tree) = arb_filesystem_path_form_descriptor().new_tree(&mut runner) {
        let p = tree.current();
        assert_eq!(p.validate(), Ok(p));
    }
    if let Ok(tree) = arb_atomic_write_form_descriptor().new_tree(&mut runner) {
        let _ = tree.current();
    }
    if let Ok(tree) = arb_filesystem_finality_declaration().new_tree(&mut runner) {
        let _ = tree.current();
    }
    if let Ok(tree) = arb_filesystem_input_slot_forms().new_tree(&mut runner) {
        let _ = tree.current();
    }
    if let Ok(tree) = arb_filesystem_stage_plan_params().new_tree(&mut runner) {
        let plan = tree.current();
        let _ = FilesystemOutputFormDescriptor::from_admitted_stage(&plan);
    }
    if let Ok(tree) = arb_filesystem_declaration().new_tree(&mut runner) {
        let _ = tree.current();
    }
}

fuzz_target!(|data: &[u8]| {
    exercise_identifier_intakes(data);
    exercise_descriptor_and_plan_admissions(data);
    exercise_seeded_strategies(data);
});

