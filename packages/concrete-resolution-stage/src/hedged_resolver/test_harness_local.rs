//! Shared deterministic test-only hashing, storage, and clock port stubs for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    ClockTimestampForm, ClockTimestampProductOverrides, ClockTimestampView,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_timestamp_product, build_freshness_window_bounds, build_retry_backoff_bounds,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port::{
    ClockCallFuture, ClockPortParams, ClockPortPayload, ClockPortReturn, IClockPort,
};
use hashing_port::call::{
    HashingCallDeps, HashingCallDepsOverrides, HashingCallMemberOverrides, build_hashing_call_deps,
    build_hashing_call_member,
};
use hashing_port::declaration::{HashingIdentifier, HashingOutput, HashingStagePlanParams};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use hashing_port::port::{HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleCodecKind, MerkleOutboardForm,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_outboard_product,
    build_merkle_outboard_view, build_merkle_root_product,
};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParamsOverrides, StorageRegisteredMemberOverrides,
    build_storage_call_deps, build_storage_registered_member,
};
use storage_port::declaration::{
    STORAGE_BYTES64_WIDTH, StorageKeyedRecordEntryView, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableKeyView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionMode, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseConstructorParamsOverrides, StorageTransactionResponseProduct,
    StorageTransactionResponseView, StorageTransactionResultForm, TransactionalMetadataRecordView,
    build_storage_transaction_response_product,
};
use storage_port::port::{
    IStoragePort, StorageCallFuture, StorageOutput, StoragePayload, StoragePortParams,
};

#[derive(Clone, Copy)]
pub(super) enum HashingStubBehavior {
    CommitRoot(CtMerkle512Root),
    FatalError,
}

struct StubHashingPort {
    behavior: HashingStubBehavior,
}

impl IHashingPort for StubHashingPort {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        match self.behavior {
            HashingStubBehavior::CommitRoot(ct_root) => {
                let (target_form, emit_outboard) = match params.plan_params {
                    HashingStagePlanParams::CommitMerkle {
                        target_root_form,
                        emit_outboard,
                    } => (target_root_form, emit_outboard),
                    HashingStagePlanParams::ExtractVerifiedSlice { .. }
                    | HashingStagePlanParams::VerifySliceProof { .. }
                    | HashingStagePlanParams::AnswerCustodyChallenge { .. }
                    | HashingStagePlanParams::AuditCustodyResponse
                    | HashingStagePlanParams::DigestBytes64 { .. }
                    | HashingStagePlanParams::ExpandXof { .. } => (
                        MerkleRootForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                        true,
                    ),
                };
                let codec_kind = match target_form {
                    MerkleRootForm::PlaintextPublic { codec_kind } => codec_kind,
                    MerkleRootForm::PlaintextKeyed { codec_kind, .. }
                    | MerkleRootForm::PlaintextAbsent { codec_kind }
                    | MerkleRootForm::Ciphertext { codec_kind, .. }
                    | MerkleRootForm::Sidecar { codec_kind, .. }
                    | MerkleRootForm::ClaimSet { codec_kind } => codec_kind,
                };
                let root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic { codec_kind }),
                    view: Some(MerkleRootView::PlaintextPublic {
                        root: ct_root.into_merkle_root(),
                    }),
                });
                let outboard = if emit_outboard {
                    Some(build_merkle_outboard_product(
                        MerkleOutboardProductConstructorParamsOverrides {
                            form: Some(MerkleOutboardForm::PlaintextPublic { codec_kind }),
                            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                                root: Some(ct_root.into_merkle_root()),
                                ..MerkleOutboardViewOverrides::default()
                            })),
                        },
                    ))
                } else {
                    None
                };
                Ok(HashingOutput::CommitMerkle { root, outboard })
            }
            HashingStubBehavior::FatalError => {
                Err(HashingError::new(HashingErrorConstructorParams {
                    origin: HashingErrorOrigin::PreEffectRefusal {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                            identifier: HashingIdentifier::CtMerkle,
                        },
                        unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
                    },
                }))
            }
        }
    }
}

pub(super) fn make_hashing_deps(behavior: HashingStubBehavior) -> HashingCallDeps {
    let member = build_hashing_call_member(
        Arc::new(StubHashingPort { behavior }),
        HashingCallMemberOverrides::default(),
    );
    build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(HashingIdentifier::CtMerkle, member)])),
    })
}

#[derive(Clone, Copy)]
pub(super) enum StorageStubBehavior {
    OkTransaction,
    LocalCiphertextAbsent,
}

struct StubStoragePort {
    behavior: StorageStubBehavior,
    calls: Arc<AtomicUsize>,
}

impl IStoragePort for StubStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        _payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        let (table_schema, is_read, fenced) = match params.plan_params.operation_plan() {
            StorageStageOperationPlan::Transaction {
                expected_table_schema,
                required_mode,
                requires_fencing_token,
                ..
            } => (
                expected_table_schema,
                required_mode == StorageTransactionMode::ReadOnlySnapshot,
                requires_fencing_token,
            ),
            StorageStageOperationPlan::Checkpoint { .. } => (
                StorageTableSchemaForm::Resolutions {
                    schema_version: StorageSchemaVersion::V1,
                },
                false,
                false,
            ),
        };
        if is_read {
            let records = match self.behavior {
                StorageStubBehavior::OkTransaction => vec![StorageKeyedRecordEntryView {
                    key: StorageTableKeyView::Bytes64Key([0x11_u8; STORAGE_BYTES64_WIDTH]),
                    record: StorageTableRecordView::TransactionalMetadata(Box::new(
                        TransactionalMetadataRecordView {
                            record_schema_version: StorageSchemaVersion::V1,
                            settlement_tier: None,
                            stage_idempotency_key: None,
                            updated_at_unix_millis: 1_700_000_000_000_u64,
                            canonical_data_bytes: b"local_ciphertext_present".to_vec(),
                        },
                    )),
                }],
                StorageStubBehavior::LocalCiphertextAbsent => Vec::new(),
            };
            let form = StorageTransactionResultForm::SnapshotRecords { table_schema };
            let built = StorageTransactionResponseProduct::try_new(
                StorageTransactionResponseConstructorParams {
                    form,
                    view: StorageTransactionResponseView::SnapshotRecords { records },
                },
            );
            let resp = match built {
                Ok(product) => product,
                Err(_) => build_storage_transaction_response_product(
                    StorageTransactionResponseConstructorParamsOverrides::default(),
                ),
            };
            Box::pin(ready(Ok(StorageOutput::Transaction(resp))))
        } else {
            let form = StorageTransactionResultForm::CommittedWriteReceipt {
                table_schema,
                fenced,
            };
            let built = StorageTransactionResponseProduct::try_new(
                StorageTransactionResponseConstructorParams {
                    form,
                    view: StorageTransactionResponseView::CommittedWrite {
                        applied_operation_count: 1_u16,
                        committed_at_unix_millis: 1_700_000_000_000_u64,
                        authoritative_fencing_token: None,
                        retained_holding_kind: None,
                    },
                },
            );
            let resp = match built {
                Ok(product) => product,
                Err(_) => build_storage_transaction_response_product(
                    StorageTransactionResponseConstructorParamsOverrides::default(),
                ),
            };
            Box::pin(ready(Ok(StorageOutput::Transaction(resp))))
        }
    }
}

pub(super) fn make_storage_deps(
    behavior: StorageStubBehavior,
) -> (StorageCallDeps, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let member = build_storage_registered_member(
        Arc::new(StubStoragePort {
            behavior,
            calls: Arc::clone(&calls),
        }),
        StorageRegisteredMemberOverrides::default(),
    );
    let deps = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(vec![member]),
    });
    (deps, calls)
}

#[derive(Clone, Copy)]
pub(super) enum ClockStubBehavior {
    ImmediateReady,
    WaitFatalError,
}

struct StubClockPort {
    behavior: ClockStubBehavior,
}

impl IClockPort for StubClockPort {
    fn read(&self, params: ClockPortParams, _payload: ClockPortPayload) -> ClockPortReturn {
        let output_form = params.plan_params.requested_form.expected_output_form();
        let view = match output_form {
            ClockTimestampForm::WallClock => ClockTimestampView::WallClock {
                unix_millis: 1_700_000_000_000_u64,
            },
            ClockTimestampForm::Monotonic => ClockTimestampView::Monotonic {
                monotonic_millis: 10_000_u64,
            },
            ClockTimestampForm::FreshnessEvaluated(_)
            | ClockTimestampForm::RetryWindowCompleted(_) => ClockTimestampView::WallClock {
                unix_millis: 1_700_000_000_000_u64,
            },
        };
        Ok(build_clock_timestamp_product(
            ClockTimestampProductOverrides {
                form: Some(output_form),
                view: Some(view),
            },
        ))
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        _payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        match self.behavior {
            ClockStubBehavior::ImmediateReady => {
                let output_form = params.plan_params.requested_form.expected_output_form();
                let product = build_clock_timestamp_product(ClockTimestampProductOverrides {
                    form: Some(output_form),
                    view: Some(ClockTimestampView::RetryWindowCompleted {
                        started_monotonic_millis: 10_000_u64,
                        completed_monotonic_millis: 10_150_u64,
                        waited_millis: 150_u64,
                    }),
                });
                Box::pin(ready(Ok(product)))
            }
            ClockStubBehavior::WaitFatalError => {
                let err = ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::PreEffectFailure,
                    cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::RequestInput,
                    }),
                });
                Box::pin(ready(Err(err)))
            }
        }
    }
}

pub(super) fn make_clock_deps(behavior: ClockStubBehavior) -> CallClockDeps {
    let decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides::default(),
            )),
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let member = build_wired_clock_member(
        Box::new(StubClockPort { behavior }),
        WiredClockMemberOverrides {
            declaration: Some(decl),
        },
    );
    build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, member)]),
        CallClockDepsOverrides::default(),
    )
}
