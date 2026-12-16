//! Coverage-guided `libfuzzer-sys` fuzz target for `storage_port::declaration` untrusted receipt decoders and
//! boundary admissions (`XA-03`, `SW-05`).

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use storage_port::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointRequestParams,
    DecodeStorageCheckpointResponseParams, DecodeStorageTransactionRequestParams,
    DecodeStorageTransactionResponseParams, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketConstructorParams, StorageBudgetDomain, StorageCheckpointForm,
    StorageCheckpointInvocationInputs, StorageCheckpointOperationKind,
    StorageCheckpointRequestConstructorParams, StorageCheckpointRequestProduct,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResultForm, StorageCrashRepetitionBehavior, StorageCrossSlotRelation,
    StorageDeclaration, StorageDeclarationConstructorParams, StorageDeclarationDomain,
    StorageEncodingVersion, StorageFinalityMode, StorageHoldingKind, StorageIdentifier,
    StorageInheritedProperty, StorageInnerBackingKind, StorageInputSlot, StorageIsolationLevel,
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageProductKind,
    StorageRecordOperationKind, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableId, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseProduct, StorageTransactionResultForm,
    arb_malformed_single_use_storage_checkpoint_ticket,
    arb_malformed_single_use_storage_checkpoint_ticket_for_form,
    arb_malformed_storage_checkpoint_request, arb_malformed_storage_checkpoint_request_for_form,
    arb_malformed_storage_checkpoint_response, arb_malformed_storage_checkpoint_response_for_form,
    arb_malformed_storage_transaction_request, arb_malformed_storage_transaction_request_for_form,
    arb_malformed_storage_transaction_response,
    arb_malformed_storage_transaction_response_for_form, arb_single_use_storage_checkpoint_ticket,
    arb_single_use_storage_checkpoint_ticket_for_form, arb_storage_checkpoint_request,
    arb_storage_checkpoint_request_for_form, arb_storage_checkpoint_response,
    arb_storage_checkpoint_response_for_form, arb_storage_transaction_request,
    arb_storage_transaction_request_for_form, arb_storage_transaction_response,
    arb_storage_transaction_response_for_form,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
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

fn exercise_identifiers_forms_and_declarations(data: &[u8]) {
    for &byte in data.iter().take(24) {
        check_closed_wire_codes!(
            byte,
            [
                StorageDeclarationDomain,
                StorageIdentifier,
                StorageEncodingVersion,
                StorageSchemaVersion,
                StorageRootIdentifier,
                StorageBudgetDomain,
                StorageHoldingKind,
                StorageTableId,
                StorageTransactionMode,
                StorageIsolationLevel,
                StorageRecordOperationKind,
                StorageCheckpointOperationKind,
                StorageInputSlot,
                StorageInheritedProperty,
                StorageProductKind,
                StorageFinalityMode,
                StorageCrashRepetitionBehavior,
                StorageInnerBackingKind,
                StorageCrossSlotRelation,
                StorageTableSchemaForm,
                StorageTransactionForm,
                StorageTransactionResultForm,
                StorageCheckpointForm,
                StorageCheckpointResultForm,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                StorageDeclarationDomain,
                StorageIdentifier,
                StorageEncodingVersion,
                StorageSchemaVersion,
                StorageRootIdentifier,
                StorageBudgetDomain,
                StorageHoldingKind,
                StorageTableId,
                StorageTransactionMode,
                StorageIsolationLevel,
                StorageRecordOperationKind,
                StorageCheckpointOperationKind,
                StorageInputSlot,
                StorageInheritedProperty,
                StorageProductKind,
                StorageFinalityMode,
                StorageCrashRepetitionBehavior,
                StorageInnerBackingKind,
                StorageCrossSlotRelation,
                StorageTableSchemaForm,
                StorageTransactionForm,
                StorageTransactionResultForm,
                StorageCheckpointForm,
                StorageCheckpointResultForm,
            ]
        );
    }

    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(0);
    let b2 = data.get(2).copied().unwrap_or(0);
    let b3 = data.get(3).copied().unwrap_or(0);

    let table_schema = select_from_slice(
        &StorageTableSchemaForm::ALL,
        b0,
        StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        },
    );
    let tx_form = select_from_slice(
        &StorageTransactionForm::ALL,
        b1,
        StorageTransactionForm::AtomicWrite { table_schema },
    );
    let cp_form = select_from_slice(
        &StorageCheckpointForm::ALL,
        b2,
        StorageCheckpointForm::CreateCheckpoint {
            store_root: StorageRootIdentifier::JobStore,
            schema_version: StorageSchemaVersion::V1,
        },
    );

    let mut scoped_store_roots = BTreeSet::new();
    for (idx, root) in StorageRootIdentifier::ALL.into_iter().enumerate() {
        let mask = 1_u8
            .checked_shl(u32::try_from(idx).unwrap_or(0))
            .unwrap_or(0);
        if b3 & mask != 0 {
            scoped_store_roots.insert(root);
        }
    }
    let mut cross_slot_relations = BTreeSet::new();
    for (idx, rel) in StorageCrossSlotRelation::ALL.into_iter().enumerate() {
        let mask = 1_u8
            .checked_shl(u32::try_from(idx).unwrap_or(0))
            .unwrap_or(0);
        if b2 & mask != 0 {
            cross_slot_relations.insert(rel);
        }
    }
    let finality_mode = match b1.checked_rem(4).unwrap_or(0) {
        0 => None,
        1 => Some(StorageFinalityMode::Compensable),
        2 => Some(StorageFinalityMode::Resumable),
        _ => Some(StorageFinalityMode::Terminal),
    };
    let _ = StorageDeclaration::try_new(StorageDeclarationConstructorParams {
        member_id: StorageIdentifier::Redb,
        scoped_store_roots,
        accepted_table_schemas: BTreeSet::from([table_schema]),
        accepted_transaction_forms: BTreeSet::from([tx_form]),
        accepted_checkpoint_forms: BTreeSet::from([cp_form]),
        min_retained_schema_version: StorageSchemaVersion::V1,
        max_supported_schema_version: StorageSchemaVersion::V1,
        max_operations_per_transaction: u16::from(b0.checked_rem(20).unwrap_or(0)),
        cross_slot_relations,
        inner_backing: select_from_slice(
            &StorageInnerBackingKind::ALL,
            b0,
            StorageInnerBackingKind::ScopedFilesystem,
        ),
        performs_irreversible_effect: b0 & 1 == 0,
        finality_mode,
        crash_repetition: select_from_slice(
            &StorageCrashRepetitionBehavior::ALL,
            b1,
            StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
        ),
        can_raise_post_admission_refusal: b2 & 1 == 0,
        refusal_can_follow_own_effect: b3 & 1 != 0,
    });

    let _ = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: table_schema,
            required_mode: select_from_slice(
                &StorageTransactionMode::ALL,
                b1,
                StorageTransactionMode::ReadWriteAtomic,
            ),
            requires_fencing_token: b2 & 1 != 0,
            max_batch_operations: u16::from(b3.checked_rem(20).unwrap_or(0)),
        },
    });
    let _ = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Checkpoint {
            target_store_root: cp_form.store_root(),
            operation_kind: cp_form.operation_kind(),
            source_or_active_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        },
    });
}

fn exercise_seeded_receipt_decoders(data: &[u8], seed: &[u8; 32]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    let tx_form = select_from_slice(
        &StorageTransactionForm::ALL,
        s0,
        StorageTransactionForm::ReadSnapshot {
            table_schema: StorageTableSchemaForm::Jobs {
                schema_version: StorageSchemaVersion::V1,
            },
        },
    );
    if let Ok(tree) =
        arb_malformed_storage_transaction_request_for_form(tx_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeStorageTransactionRequestParams {
                    accepted_form: tx_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_storage_transaction_request().new_tree(&mut runner) {
        let mal = tree.current();
        assert!(
            mal.decode_receipt(DecodeStorageTransactionRequestParams {
                accepted_form: mal.form(),
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_storage_transaction_request_for_form(tx_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: tx_form,
        }) {
            assert_eq!(
                StorageTransactionRequestProduct::try_new(
                    StorageTransactionRequestConstructorParams {
                        form: tx_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid)
            );
        }
    }
    if let Ok(tree) = arb_storage_transaction_request().new_tree(&mut runner) {
        let valid = tree.current();
        let form = valid.form();
        assert!(
            valid
                .decode_receipt(DecodeStorageTransactionRequestParams {
                    accepted_form: form,
                })
                .is_ok()
        );
    }

    let tx_res_form = select_from_slice(
        &StorageTransactionResultForm::ALL,
        s1,
        StorageTransactionResultForm::from_request_form(tx_form),
    );
    if let Ok(tree) =
        arb_malformed_storage_transaction_response_for_form(tx_res_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeStorageTransactionResponseParams {
                    accepted_form: tx_res_form,
                    expected_request_form: None,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_storage_transaction_response().new_tree(&mut runner) {
        let mal = tree.current();
        assert!(
            mal.decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: mal.form(),
                expected_request_form: None,
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_storage_transaction_response_for_form(tx_res_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: tx_res_form,
            expected_request_form: None,
        }) {
            assert_eq!(
                StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form: tx_res_form,
                        view: decoded.view,
                    },
                ),
                Ok(valid)
            );
        }
    }
    if let Ok(tree) = arb_storage_transaction_response().new_tree(&mut runner) {
        let valid = tree.current();
        assert!(
            valid
                .decode_receipt(DecodeStorageTransactionResponseParams {
                    accepted_form: valid.form(),
                    expected_request_form: None,
                })
                .is_ok()
        );
    }

    let cp_form = select_from_slice(
        &StorageCheckpointForm::ALL,
        s2,
        StorageCheckpointForm::PrepareMigration {
            store_root: StorageRootIdentifier::JobStore,
            source_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        },
    );
    if cp_form.requires_single_use_ticket()
        && let Ok(tree) = arb_malformed_single_use_storage_checkpoint_ticket_for_form(cp_form)
            .new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                    accepted_form: cp_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_single_use_storage_checkpoint_ticket().new_tree(&mut runner) {
        let mal = tree.current();
        assert!(
            mal.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                accepted_form: mal.checkpoint_form(),
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_single_use_storage_checkpoint_ticket().new_tree(&mut runner) {
        let valid_ticket = tree.current();
        let form = valid_ticket.checkpoint_form();
        if let Ok(view) =
            valid_ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                accepted_form: form,
            })
        {
            assert_eq!(
                SingleUseStorageCheckpointTicket::try_new(
                    SingleUseStorageCheckpointTicketConstructorParams {
                        checkpoint_form: form,
                        view,
                    },
                ),
                Ok(valid_ticket)
            );
        }
    }

    if let Ok(tree) =
        arb_malformed_storage_checkpoint_request_for_form(cp_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeStorageCheckpointRequestParams {
                    accepted_form: cp_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_storage_checkpoint_request().new_tree(&mut runner) {
        let mal = tree.current();
        assert!(
            mal.decode_receipt(DecodeStorageCheckpointRequestParams {
                accepted_form: mal.form(),
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_storage_checkpoint_request_for_form(cp_form).new_tree(&mut runner) {
        let valid_req = tree.current();
        if let Ok(decoded) = valid_req.decode_receipt(DecodeStorageCheckpointRequestParams {
            accepted_form: cp_form,
        }) {
            assert_eq!(
                StorageCheckpointRequestProduct::try_new(
                    StorageCheckpointRequestConstructorParams {
                        form: cp_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid_req.clone())
            );
        }
        let maybe_ticket = if cp_form.requires_single_use_ticket() {
            arb_single_use_storage_checkpoint_ticket_for_form(cp_form)
                .new_tree(&mut runner)
                .ok()
                .map(|t| t.current())
        } else {
            None
        };
        let inputs = StorageCheckpointInvocationInputs {
            request: valid_req,
            migration_ticket: maybe_ticket,
        };
        let _ = inputs.validate_for_form(cp_form);
    }
    if let Ok(tree) = arb_storage_checkpoint_request().new_tree(&mut runner) {
        let valid = tree.current();
        assert!(
            valid
                .decode_receipt(DecodeStorageCheckpointRequestParams {
                    accepted_form: valid.form(),
                })
                .is_ok()
        );
    }

    let cp_res_form = StorageCheckpointResultForm::from_request_form(cp_form);
    if let Ok(tree) =
        arb_malformed_storage_checkpoint_response_for_form(cp_res_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeStorageCheckpointResponseParams {
                    accepted_form: cp_res_form,
                    expected_request_form: None,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_storage_checkpoint_response().new_tree(&mut runner) {
        let mal = tree.current();
        assert!(
            mal.decode_receipt(DecodeStorageCheckpointResponseParams {
                accepted_form: mal.form(),
                expected_request_form: None,
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_storage_checkpoint_response_for_form(cp_res_form).new_tree(&mut runner) {
        let valid_res = tree.current();
        if let Ok(decoded) = valid_res.decode_receipt(DecodeStorageCheckpointResponseParams {
            accepted_form: cp_res_form,
            expected_request_form: Some(cp_form),
        }) {
            assert_eq!(
                StorageCheckpointResponseProduct::try_new(
                    StorageCheckpointResponseConstructorParams {
                        form: cp_res_form,
                        view: decoded.view,
                    },
                ),
                Ok(valid_res)
            );
        }
    }
    if let Ok(tree) = arb_storage_checkpoint_response().new_tree(&mut runner) {
        let valid = tree.current();
        assert!(
            valid
                .decode_receipt(DecodeStorageCheckpointResponseParams {
                    accepted_form: valid.form(),
                    expected_request_form: None,
                })
                .is_ok()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_identifiers_forms_and_declarations(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
