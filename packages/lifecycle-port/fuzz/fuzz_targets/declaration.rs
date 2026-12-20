//! Coverage-guided `libfuzzer-sys` fuzz target for `lifecycle_port::declaration` untrusted intakes (`SI-06`, `IC-03`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60` (bounded per-input length and run duration).

#![no_main]

use std::collections::BTreeSet;
use std::sync::Once;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
};
use libfuzzer_sys::fuzz_target;
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind,
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleCommandProductReceiptParams,
    LifecycleCrashRepetitionBehavior, LifecycleDeclarationDomain, LifecycleEncodingVersion,
    LifecycleExpectedCommandRelation, LifecycleFinalityBoundaryParams,
    LifecycleFinalityDeclaration, LifecycleFinalityMode, LifecycleFinalityVerifiedParamsOverrides,
    LifecycleFormConformanceDeps, LifecycleFormConformanceParams, LifecycleFormConformancePayload,
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleInheritedProperty, LifecycleInputSlot,
    LifecycleLockScope, LifecycleLockStatus, LifecycleMemberDeclaration,
    LifecycleMemberDeclarationBoundaryParams, LifecycleMemberDeclarationBoundaryParamsOverrides,
    LifecycleOperationKind, LifecycleOutcomeDecodeFromSlotParams, LifecycleOutcomeFormDescriptor,
    LifecycleOutcomeProduct, LifecycleOutcomeProductReceiptParams,
    LifecycleOutcomeToSettledSlotParams, LifecyclePrivilegeScope, LifecycleRefusalPosture,
    LifecycleRestartPolicy, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleSlotRelation, LifecycleStagePlanBoundaryParams, LifecycleStagePlanParams,
    LifecycleTargetKind, LifecycleUnitName, LifecycleUnitNameConstructorParams,
    arb_lifecycle_command_product, arb_lifecycle_outcome_product,
    arb_malformed_lifecycle_command_product, arb_malformed_lifecycle_outcome_product,
    arb_malformed_single_use_lifecycle_authorization, arb_mismatched_lifecycle_input_pair,
    arb_related_lifecycle_input_pair, arb_single_use_lifecycle_authorization,
    build_lifecycle_finality_declaration, build_lifecycle_member_declaration_boundary_params,
    run_lifecycle_declaration_form_conformance, wrap_untrusted_lifecycle_command_bytes,
    wrap_untrusted_lifecycle_outcome_bytes,
    wrap_untrusted_single_use_lifecycle_authorization_bytes,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

static CONFORMANCE_WARMUP: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x9D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn byte_at(data: &[u8], idx: usize) -> u8 {
    data.get(idx).copied().unwrap_or(0_u8)
}

fn pick<T: Copy>(items: &[T], selector: u8) -> Option<T> {
    let idx = usize::from(selector).checked_rem(items.len())?;
    items.get(idx).copied()
}

fn pick_subset<T: Copy + Ord>(items: &[T], mask: u16) -> BTreeSet<T> {
    let mut out = BTreeSet::new();
    for (idx, &item) in items.iter().enumerate() {
        if let Ok(shift) = u32::try_from(idx)
            && let Some(bit) = 1_u16.checked_shl(shift)
            && (mask & bit) != 0
        {
            out.insert(item);
        }
    }
    out
}

macro_rules! for_all_closed_identifiers {
    ($callback:ident, $arg:expr) => {
        $callback!(
            $arg,
            [
                LifecycleDeclarationDomain,
                LifecycleEncodingVersion,
                LifecycleIdentifier,
                LifecycleHostPlatform,
                LifecyclePrivilegeScope,
                LifecycleLockScope,
                LifecycleTargetKind,
                LifecycleOperationKind,
                LifecycleFinalityMode,
                LifecycleRefusalPosture,
                LifecycleCrashRepetitionBehavior,
                LifecycleRestartPolicy,
                LifecycleAuthorizationKind,
                LifecycleLockStatus,
                LifecycleServiceRegistrationState,
                LifecycleServiceRuntimeState,
                LifecycleInputSlot,
                LifecycleInheritedProperty,
                LifecycleSlotRelation,
            ]
        );
    };
}

macro_rules! check_closed_wire_codes {
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_wire_code($byte) {
                assert_eq!(variant.wire_code(), $byte);
                assert_eq!($ty::try_from($byte), Ok(variant));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_name($text) {
                assert_eq!(variant.name(), $text);
                assert_eq!($ty::try_from($text), Ok(variant));
            }
        )*
    };
}

fn exercise_closed_identifiers(data: &[u8]) {
    for &byte in data.iter().take(24) {
        for_all_closed_identifiers!(check_closed_wire_codes, byte);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        for_all_closed_identifiers!(check_closed_names, text);
        if let Ok(unit) = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
            name: text.to_owned(),
        }) {
            assert_eq!(unit.as_str(), text);
            assert_eq!(unit.as_bytes(), text.as_bytes());
        }
    }
}

fn exercise_boundary_constructors(data: &[u8]) -> Option<()> {
    let finality_mode = pick(&LifecycleFinalityMode::ALL, byte_at(data, 0))?;
    let refusal_posture = pick(&LifecycleRefusalPosture::ALL, byte_at(data, 1))?;
    let default_crash_repetition = pick(&LifecycleCrashRepetitionBehavior::ALL, byte_at(data, 2))?;
    let can_refuse_after_admission = (byte_at(data, 3) & 1) != 0;
    let finality_params = LifecycleFinalityBoundaryParams {
        finality_mode,
        refusal_posture,
        default_crash_repetition,
        can_refuse_after_admission,
    };
    let maybe_finality = LifecycleFinalityDeclaration::try_new(finality_params);
    if let Ok(decl) = maybe_finality {
        assert_eq!(decl.finality_mode(), finality_mode);
        assert_eq!(decl.refusal_posture(), refusal_posture);
        assert_eq!(decl.default_crash_repetition(), default_crash_repetition);
        assert_eq!(
            decl.can_refuse_after_admission(),
            can_refuse_after_admission
        );
    }

    let operation = pick(&LifecycleOperationKind::ALL, byte_at(data, 4))?;
    let host_platform = pick(&LifecycleHostPlatform::ALL, byte_at(data, 5))?;
    let privilege_scope = pick(&LifecyclePrivilegeScope::ALL, byte_at(data, 6))?;
    let lock_scope = pick(&LifecycleLockScope::ALL, byte_at(data, 7))?;
    let principal_id_form = pick(&PrincipalIdFormDescriptor::ALL, byte_at(data, 8))?;
    let suite_id_form = pick(&CompatibilitySuiteIdFormDescriptor::ALL, byte_at(data, 9))?;
    let binary_root_form = pick(&MerkleRootForm::ALL, byte_at(data, 10))?;
    let auth_kind = pick(&LifecycleAuthorizationKind::ALL, byte_at(data, 11))?;
    let auth_priv = pick(&LifecyclePrivilegeScope::ALL, byte_at(data, 12))?;
    let auth_lock = pick(&LifecycleLockScope::ALL, byte_at(data, 13))?;
    let auth_principal = pick(&PrincipalIdFormDescriptor::ALL, byte_at(data, 14))?;
    let authorization_slot = if (byte_at(data, 15) & 1) == 0 {
        LifecycleAuthorizationSlotForm::Absent
    } else {
        LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
            authorization_kind: auth_kind,
            privilege_scope: auth_priv,
            lock_scope: auth_lock,
            principal_id_form: auth_principal,
        })
    };
    let slot_relation = if (byte_at(data, 15) & 2) == 0 {
        None
    } else {
        Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor)
    };
    let plan_finality = match byte_at(data, 15) & 0x0C {
        0x00 => None,
        0x04 => Some(LifecycleFinalityMode::Compensable),
        _ => Some(LifecycleFinalityMode::Resumable),
    };
    let crash_repetition_admitted = (byte_at(data, 15) & 0x10) != 0;
    if let Ok(plan) = LifecycleStagePlanParams::try_new(LifecycleStagePlanBoundaryParams {
        operation,
        host_platform,
        privilege_scope,
        lock_scope,
        principal_id_form,
        suite_id_form,
        binary_root_form,
        authorization_slot,
        slot_relation,
        finality_mode: plan_finality,
        crash_repetition_admitted,
    }) {
        assert_eq!(plan.operation(), operation);
        assert_eq!(plan.host_platform(), host_platform);
        let _ = plan.expected_command_form();
        let _ = plan.expected_input_forms();
        let _ = plan.computed_outcome_form();
    }

    let mut mutated_member = build_lifecycle_member_declaration_boundary_params(
        LifecycleMemberDeclarationBoundaryParamsOverrides::default(),
    );
    let mutation_flags = byte_at(data, 16);
    if (mutation_flags & 0x01) != 0 {
        mutated_member.accepted_privilege_scopes =
            pick_subset(&LifecyclePrivilegeScope::ALL, u16::from(byte_at(data, 17)));
    }
    if (mutation_flags & 0x02) != 0 {
        mutated_member.accepted_operations = pick_subset(
            &LifecycleOperationKind::ALL,
            u16::from_le_bytes([byte_at(data, 18), byte_at(data, 19)]),
        );
    }
    if (mutation_flags & 0x04) != 0 {
        mutated_member.accepted_finality_modes =
            pick_subset(&LifecycleFinalityMode::ALL, u16::from(byte_at(data, 20)));
    }
    if (mutation_flags & 0x08) != 0 {
        mutated_member.crash_repeating_operations = pick_subset(
            &LifecycleOperationKind::ALL,
            u16::from_le_bytes([byte_at(data, 21), byte_at(data, 22)]),
        );
    }
    if (mutation_flags & 0x10) != 0 {
        mutated_member.accepted_command_forms.clear();
    }
    if (mutation_flags & 0x20) != 0 {
        mutated_member.emitted_outcome_forms.clear();
    }
    if let Ok(decl) = maybe_finality {
        mutated_member.finality_declaration = decl;
    }
    if let Ok(member) = LifecycleMemberDeclaration::try_new(mutated_member.clone()) {
        assert_eq!(member.identifier(), mutated_member.identifier);
        assert_eq!(member.host_platform(), mutated_member.host_platform);
    }

    if let Some(identifier) = pick(&LifecycleIdentifier::ALL, byte_at(data, 23)) {
        let scratch_member = LifecycleMemberDeclarationBoundaryParams {
            identifier,
            host_platform,
            accepted_privilege_scopes: pick_subset(
                &LifecyclePrivilegeScope::ALL,
                u16::from(byte_at(data, 24)),
            ),
            accepted_lock_scopes: pick_subset(
                &LifecycleLockScope::ALL,
                u16::from(byte_at(data, 25)),
            ),
            accepted_principal_id_forms: pick_subset(
                &PrincipalIdFormDescriptor::ALL,
                u16::from(byte_at(data, 26)),
            ),
            accepted_suite_id_forms: pick_subset(
                &CompatibilitySuiteIdFormDescriptor::ALL,
                u16::from(byte_at(data, 27)),
            ),
            accepted_binary_root_codecs: pick_subset(
                &MerkleCodecKind::ALL,
                u16::from(byte_at(data, 28)),
            ),
            accepted_operations: pick_subset(
                &LifecycleOperationKind::ALL,
                u16::from_le_bytes([byte_at(data, 29), byte_at(data, 30)]),
            ),
            accepted_command_forms: BTreeSet::new(),
            accepted_authorization_slots: BTreeSet::new(),
            emitted_outcome_forms: BTreeSet::new(),
            accepted_finality_modes: pick_subset(
                &LifecycleFinalityMode::ALL,
                u16::from(byte_at(data, 31)),
            ),
            finality_declaration: maybe_finality.unwrap_or_else(|_| {
                build_lifecycle_finality_declaration(
                    LifecycleFinalityVerifiedParamsOverrides::default(),
                )
            }),
            crash_repeating_operations: BTreeSet::new(),
        };
        let _ = LifecycleMemberDeclaration::try_new(scratch_member);
    }
    Some(())
}

fn exercise_raw_decoders(data: &[u8]) -> Option<()> {
    let host_platform = pick(&LifecycleHostPlatform::ALL, byte_at(data, 0))?;
    let privilege_scope = pick(&LifecyclePrivilegeScope::ALL, byte_at(data, 1))?;
    let lock_scope = pick(&LifecycleLockScope::ALL, byte_at(data, 2))?;
    let principal_id_form = pick(&PrincipalIdFormDescriptor::ALL, byte_at(data, 3))?;
    let suite_id_form = pick(&CompatibilitySuiteIdFormDescriptor::ALL, byte_at(data, 4))?;
    let binary_root_codec = pick(&MerkleCodecKind::ALL, byte_at(data, 5))?;
    let authorization_kind = pick(&LifecycleAuthorizationKind::ALL, byte_at(data, 6))?;

    let command_forms = [
        LifecycleCommandFormDescriptor::SingleInstanceLock {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
        },
        LifecycleCommandFormDescriptor::DaemonService {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form,
            binary_root_codec,
        },
    ];
    let auth_form = LifecycleAuthorizationFormDescriptor {
        authorization_kind,
        privilege_scope,
        lock_scope,
        principal_id_form,
    };

    for cmd_form in command_forms {
        let raw_cmd = wrap_untrusted_lifecycle_command_bytes(cmd_form, data.to_vec());
        let _ = raw_cmd.decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: cmd_form,
        });

        let raw_auth =
            wrap_untrusted_single_use_lifecycle_authorization_bytes(auth_form, data.to_vec());
        let _ = raw_auth.decode_receipt(LifecycleAuthorizationReceiptParams {
            accepted_form: auth_form,
            expected_command: None,
        });
        let _ = raw_auth.decode_receipt(LifecycleAuthorizationReceiptParams {
            accepted_form: auth_form,
            expected_command: Some(LifecycleExpectedCommandRelation {
                command: &raw_cmd,
                accepted_command_form: cmd_form,
            }),
        });
    }

    let provisional = (byte_at(data, 7) & 1) != 0;
    let outcome_forms = [
        LifecycleOutcomeFormDescriptor::LockOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            provisional,
        },
        LifecycleOutcomeFormDescriptor::ServiceOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form,
            binary_root_codec,
            provisional,
        },
    ];

    for outcome_form in outcome_forms {
        let raw_outcome = wrap_untrusted_lifecycle_outcome_bytes(outcome_form, data.to_vec());
        let _ = raw_outcome.decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: outcome_form,
        });
    }

    if !data.is_empty() {
        let slot_index = u16::from(byte_at(data, 8));
        for custody_mode in OutputSlotCustodyMode::ALL {
            if let Ok(slot) = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                slot_index,
                custody_mode,
                encoded_bytes: data.to_vec(),
            }) {
                for outcome_form in outcome_forms {
                    let result = LifecycleOutcomeProduct::decode_from_outcome_slot(
                        LifecycleOutcomeDecodeFromSlotParams {
                            slot: &slot,
                            accepted_form: outcome_form,
                        },
                    );
                    if custody_mode != OutputSlotCustodyMode::PublicMultiUse {
                        assert!(result.is_err());
                    }
                }
            }
        }
    }
    Some(())
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    if let Ok(tree) = arb_lifecycle_command_product().new_tree(&mut runner) {
        let cmd = tree.current();
        let form = cmd.form_descriptor();
        assert!(
            cmd.decode_receipt(LifecycleCommandProductReceiptParams {
                accepted_form: form,
            })
            .is_ok()
        );
        if let Ok(bad_tree) = arb_malformed_lifecycle_command_product(form).new_tree(&mut runner) {
            assert!(
                bad_tree
                    .current()
                    .decode_receipt(LifecycleCommandProductReceiptParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }

    if let Ok(tree) = arb_single_use_lifecycle_authorization().new_tree(&mut runner) {
        let auth = tree.current();
        let form = auth.form_descriptor();
        assert!(
            auth.decode_receipt(LifecycleAuthorizationReceiptParams {
                accepted_form: form,
                expected_command: None,
            })
            .is_ok()
        );
        if let Ok(bad_tree) =
            arb_malformed_single_use_lifecycle_authorization(form).new_tree(&mut runner)
        {
            assert!(
                bad_tree
                    .current()
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: form,
                        expected_command: None,
                    })
                    .is_err()
            );
        }
    }

    if let Ok(tree) = arb_related_lifecycle_input_pair().new_tree(&mut runner) {
        let pair = tree.current();
        assert!(
            pair.authorization
                .decode_receipt(LifecycleAuthorizationReceiptParams {
                    accepted_form: pair.authorization.form_descriptor(),
                    expected_command: Some(LifecycleExpectedCommandRelation {
                        command: &pair.command,
                        accepted_command_form: pair.command.form_descriptor(),
                    }),
                })
                .is_ok()
        );
    }

    if let Ok(tree) = arb_mismatched_lifecycle_input_pair().new_tree(&mut runner) {
        let pair = tree.current();
        assert!(
            pair.authorization
                .decode_receipt(LifecycleAuthorizationReceiptParams {
                    accepted_form: pair.authorization.form_descriptor(),
                    expected_command: Some(LifecycleExpectedCommandRelation {
                        command: &pair.command,
                        accepted_command_form: pair.command.form_descriptor(),
                    }),
                })
                .is_err()
        );
    }

    if let Ok(tree) = arb_lifecycle_outcome_product().new_tree(&mut runner) {
        let outcome = tree.current();
        let form = outcome.form_descriptor();
        assert!(
            outcome
                .decode_receipt(LifecycleOutcomeProductReceiptParams {
                    accepted_form: form,
                })
                .is_ok()
        );
        if let Ok(slot) =
            outcome.to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0 })
        {
            let restored = LifecycleOutcomeProduct::decode_from_outcome_slot(
                LifecycleOutcomeDecodeFromSlotParams {
                    slot: &slot,
                    accepted_form: form,
                },
            );
            assert_eq!(restored, Ok(outcome));
        }
        if let Ok(bad_tree) = arb_malformed_lifecycle_outcome_product(form).new_tree(&mut runner) {
            assert!(
                bad_tree
                    .current()
                    .decode_receipt(LifecycleOutcomeProductReceiptParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    CONFORMANCE_WARMUP.call_once(|| {
        let result = run_lifecycle_declaration_form_conformance(
            &LifecycleFormConformanceDeps,
            LifecycleFormConformanceParams {
                proptest_cases: 1,
                seed,
            },
            LifecycleFormConformancePayload {
                regression_cases: Vec::new(),
            },
        );
        assert!(result.is_ok());
    });
    exercise_closed_identifiers(bounded);
    let _ = exercise_boundary_constructors(bounded);
    let _ = exercise_raw_decoders(bounded);
    exercise_seeded_generators(&seed);
});
