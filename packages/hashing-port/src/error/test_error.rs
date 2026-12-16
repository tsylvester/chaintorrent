//! Unit tests proving `HashingError` total construction, non-consuming inspection, opaque member-source recovery and
//! downcasting, consuming single-use move recovery, unrecovered drop scrubbing, secret-free `Debug`/`Display`, and
//! outer equality for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomePayload, build_fencing_token, build_observed_service_settlement,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_commit_params, build_single_use_wrapper,
};

use crate::declaration::{
    HashingByteInputFormOverrides, HashingByteInputRole, HashingIdentifier, HashingInputSlot,
    HashingOperationKind, build_hashing_byte_input_form,
};

use super::{
    HashingDisposition, HashingError, HashingErrorCause, HashingErrorConstructorParams,
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingErrorParts,
    HashingErrorPartsOverrides, HashingPostCustodyDisposition, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingRefusalDetail,
    HashingSlotForm, HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides,
    build_hashing_error, build_hashing_error_constructor_params, build_hashing_error_parts,
    build_hashing_synthetic_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct NestedConcreteMemberError {
    stage_step: u8,
    inner_family_error: HashingError,
}

impl std::fmt::Display for NestedConcreteMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "nested_concrete_member_error(step={}, inner={})",
            self.stage_step, self.inner_family_error
        )
    }
}

impl Error for NestedConcreteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner_family_error)
    }
}

#[derive(Debug)]
struct DropTrackingMemberError {
    counter: &'static AtomicUsize,
}

impl std::fmt::Display for DropTrackingMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "drop_tracking_member_error")
    }
}

impl Error for DropTrackingMemberError {}

impl Drop for DropTrackingMemberError {
    fn drop(&mut self) {
        self.counter.fetch_add(1, Ordering::SeqCst);
    }
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-02, BRANCH-NEW-PRE-EFFECT-MEMBER, BRANCH-NEW-PRE-EFFECT-REFUSAL, BRANCH-INSPECT-DISPOSITION-CAUSE-AND-SINGLE-USE-SLICE, BRANCH-INSPECT-MEMBER-IDENTIFIER-PRESENT-OR-ABSENT, BRANCH-INSPECT-REFUSAL-DETAIL-PRESENT-OR-ABSENT
/// Contract: HashingError::new and From<HashingErrorConstructorParams> construct PreEffectMember and PreEffectRefusal errors under ValueRefusal and PreEffectFailure, preserving unconsumed SingleUseWrapper custody and non-consuming inspection projections.
/// Arrange: PreEffectMember and PreEffectRefusal constructor parameters carrying secret-backed and public SingleUseWrapper inputs alongside independent expected wrappers and refusal details.
/// Act: construct HashingError values via HashingError::new and HashingError::from, verify Send + Sync + 'static bounds, and query disposition(), cause(), member_identifier(), refusal_detail(), and unconsumed_single_use_inputs().
/// Assert: each error projects its expected HashingDisposition and HashingErrorCause, member-origin errors project Some(member_identifier) and None refusal_detail, refusal-origin errors project None member_identifier and Some(refusal_detail), and unconsumed_single_use_inputs() matches the moved wrappers without consuming them.
#[test]
fn new_and_from_construct_pre_effect_member_and_refusal_preserving_single_use_inputs() {
    // Arrange
    assert_send_sync_static::<HashingError>();
    assert_send_sync_static::<HashingErrorCause>();
    assert_send_sync_static::<HashingErrorOrigin>();
    assert_send_sync_static::<HashingErrorConstructorParams>();
    assert_send_sync_static::<HashingErrorParts>();
    assert_send_sync_static::<HashingSyntheticMemberError>();

    let member_err = build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
        operation: Some(HashingOperationKind::ExpandXof),
        detail_code: Some(42),
    });
    let slot = HashingReceiptSlot::InputSlot(HashingInputSlot::DigestSource);
    let received_form = HashingSlotForm::ByteInput(build_hashing_byte_input_form(
        HashingByteInputFormOverrides {
            input_role: Some(HashingByteInputRole::DomainMessage),
            max_payload_bytes: Some(256),
        },
    ));

    // Act
    let pre_member = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            member_identifier: HashingIdentifier::Blake3Bao,
            source: Box::new(member_err),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(Default::default())],
        }),
    });
    let pre_refusal = HashingError::from(build_hashing_error_constructor_params(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot,
                    expected_form: None,
                    received_form,
                },
                unconsumed_single_use_inputs: vec![build_public_single_use_wrapper(
                    Default::default(),
                )],
            }),
        },
    ));

    // Assert
    assert_eq!(
        pre_member.disposition(),
        HashingDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_member.member_identifier(),
        Some(HashingIdentifier::Blake3Bao)
    );
    assert_eq!(pre_member.refusal_detail(), None);
    assert_eq!(
        pre_member.cause(),
        &HashingErrorCause::MemberSource {
            member_identifier: HashingIdentifier::Blake3Bao,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
        }
    );
    assert_eq!(
        pre_member.unconsumed_single_use_inputs(),
        &[build_single_use_wrapper(Default::default())]
    );

    let expected_detail = HashingRefusalDetail::ReceiptFormRefusal {
        slot,
        expected_form: None,
        received_form,
    };
    assert_eq!(pre_refusal.disposition(), HashingDisposition::ValueRefusal);
    assert_eq!(pre_refusal.member_identifier(), None);
    assert_eq!(pre_refusal.refusal_detail(), Some(&expected_detail));
    assert_eq!(
        pre_refusal.cause(),
        &HashingErrorCause::RefusalDetail(expected_detail)
    );
    assert_eq!(
        pre_refusal.unconsumed_single_use_inputs(),
        &[build_public_single_use_wrapper(Default::default())]
    );
} // new_and_from_construct_pre_effect_member_and_refusal_preserving_single_use_inputs

/// Covers: CR-02, BRANCH-NEW-REPLAYED-OR-ALREADY-CLAIMED-ZERO-SINGLE-USE, BRANCH-NEW-POST-CUSTODY-ZERO-SINGLE-USE
/// Contract: HashingError::new constructs ReplayedSettlement, AlreadyClaimedOutput, PostCustodyMember, and PostCustodyRefusal origins with empty unconsumed_single_use_inputs and exact disposition and cause projections.
/// Arrange: a data-only SettlementOutcomeEnvelope, ReplayedSettlement, AlreadyClaimedOutput, PostCustodyMember (SettledPostEffect), and PostCustodyRefusal (AmbiguousInFlight) origins.
/// Act: construct all four HashingError instances via build_hashing_error.
/// Assert: every instance carries zero unconsumed SingleUseWrapper inputs and projects its exact HashingDisposition, member_identifier(), and refusal_detail().
#[test]
fn new_constructs_replayed_already_claimed_and_post_custody_origins_with_zero_single_use_inputs() {
    // Arrange
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(9) },
            )),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(Default::default()),
            )),
            ..Default::default()
        });
    let expected_replayed_detail = HashingRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };

    // Act
    let replayed = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::ReplayedSettlement {
            disposition: HashingDisposition::ValueRefusal,
            outcome,
        }),
    });
    let already_claimed = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::AlreadyClaimedOutput {
            disposition: HashingDisposition::PreEffectFailure,
        }),
    });
    let post_member = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PostCustodyMember {
            disposition: HashingPostCustodyDisposition::SettledPostEffect,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
        }),
    });
    let post_refusal = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PostCustodyRefusal {
            disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
            detail: HashingRefusalDetail::LiveLeaseConflict,
        }),
    });

    // Assert
    assert_eq!(replayed.disposition(), HashingDisposition::ValueRefusal);
    assert_eq!(replayed.member_identifier(), None);
    assert_eq!(replayed.refusal_detail(), Some(&expected_replayed_detail));
    assert!(replayed.unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        already_claimed.disposition(),
        HashingDisposition::PreEffectFailure
    );
    assert_eq!(already_claimed.member_identifier(), None);
    assert_eq!(
        already_claimed.refusal_detail(),
        Some(&HashingRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(already_claimed.unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        post_member.disposition(),
        HashingDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_member.member_identifier(),
        Some(HashingIdentifier::CtMerkle)
    );
    assert_eq!(post_member.refusal_detail(), None);
    assert!(post_member.unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        post_refusal.disposition(),
        HashingDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(post_refusal.member_identifier(), None);
    assert_eq!(
        post_refusal.refusal_detail(),
        Some(&HashingRefusalDetail::LiveLeaseConflict)
    );
    assert!(post_refusal.unconsumed_single_use_inputs().is_empty());
} // new_constructs_replayed_already_claimed_and_post_custody_origins_with_zero_single_use_inputs

/// Covers: CR-02, BRANCH-OPAQUE-SOURCE-BORROW-AND-STD-ERROR-SOURCE-MEMBER, BRANCH-OPAQUE-SOURCE-BORROW-AND-STD-ERROR-SOURCE-REFUSAL-NONE, BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-DOWNCAST-MEMBER-SOURCE-TYPE-MISMATCH-OR-REFUSAL
/// Contract: Error::source, member_source, and downcast_member_source borrow opaque concrete member errors in place (including nested inner-family opaque sources) and return None on refusal details or mismatched concrete error types.
/// Arrange: a direct HashingSyntheticMemberError HashingError, a NestedConcreteMemberError HashingError wrapping an inner HashingError, and a RefusalDetail HashingError.
/// Act: query Error::source, member_source, and downcast_member_source for matching and non-matching concrete types across all three errors.
/// Assert: member errors return Some from Error::source and member_source and downcast intact to their exact concrete type (preserving inner-family downcast), mismatched concrete downcasts return None, and RefusalDetail returns None across all three accessors.
#[test]
fn opaque_member_source_std_error_source_and_downcast_preserve_concrete_and_nested_errors() {
    // Arrange
    let inner_leaf = build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
        operation: Some(HashingOperationKind::VerifySliceProof),
        detail_code: Some(77),
    });
    let direct_member_err = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(inner_leaf),
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });
    let nested_outer_err = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PostCustodyMember {
            disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
            member_identifier: HashingIdentifier::Blake3Bao,
            source: Box::new(NestedConcreteMemberError {
                stage_step: 3,
                inner_family_error: build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(inner_leaf),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                }),
            }),
        }),
    });
    let refusal_err = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });

    // Act
    let direct_std_source = Error::source(&direct_member_err);
    let direct_member_source = direct_member_err.member_source();
    let direct_match = direct_member_err.downcast_member_source::<HashingSyntheticMemberError>();
    let direct_mismatch = direct_member_err.downcast_member_source::<NestedConcreteMemberError>();
    let nested_std_source = Error::source(&nested_outer_err);
    let nested_member_source = nested_outer_err.member_source();
    let nested_recovered = nested_outer_err.downcast_member_source::<NestedConcreteMemberError>();
    let refusal_std_source = Error::source(&refusal_err);
    let refusal_member_source = refusal_err.member_source();
    let refusal_downcast = refusal_err.downcast_member_source::<HashingSyntheticMemberError>();

    // Assert
    assert!(direct_std_source.is_some());
    assert!(direct_member_source.is_some());
    assert_eq!(direct_match, Some(&inner_leaf));
    assert_eq!(direct_mismatch, None);

    assert!(nested_std_source.is_some());
    assert!(nested_member_source.is_some());
    let nested = nested_recovered.expect("nested concrete member error recovers by reference");
    assert_eq!(nested.stage_step, 3);
    assert_eq!(
        nested
            .inner_family_error
            .downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&inner_leaf)
    );

    assert!(refusal_std_source.is_none());
    assert!(refusal_member_source.is_none());
    assert_eq!(refusal_downcast, None);
} // opaque_member_source_std_error_source_and_downcast_preserve_concrete_and_nested_errors

/// Covers: CR-02, BRANCH-CONSUME-INTO-SINGLE-USE-INPUTS-AND-PARTS
/// Contract: into_unconsumed_single_use_inputs and into_parts move unconsumed SingleUseWrapper vectors out by value without copying or committing them, yielding empty vectors when none were carried.
/// Arrange: a PreEffectMember HashingError carrying two SingleUseWrapper inputs, a PreEffectRefusal HashingError carrying one SingleUseWrapper input, and an AlreadyClaimedOutput HashingError carrying zero wrappers.
/// Act: consume the first via into_unconsumed_single_use_inputs() and the second and third via into_parts().
/// Assert: recovered wrappers equal their expected constant-time twins and commit cleanly once under OutputEmission, into_parts() matches the whole expected HashingErrorParts, and AlreadyClaimedOutput yields an empty wrapper vector.
#[test]
fn into_unconsumed_single_use_inputs_and_into_parts_move_wrappers_once_for_commit() {
    // Arrange
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let su_secret_desc = SingleUseFormDescriptor::Unscoped { secret_form };
    let err_with_two = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            unconsumed_single_use_inputs: vec![
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_secret_desc),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0xA1_u8; 16]),
                        },
                    ))),
                }),
                build_public_single_use_wrapper(Default::default()),
            ],
        }),
    });
    let err_for_parts = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: HashingIdentifier::Blake3Bao,
            },
            unconsumed_single_use_inputs: vec![build_public_single_use_wrapper(Default::default())],
        }),
    });
    let err_empty = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::AlreadyClaimedOutput {
            disposition: HashingDisposition::ValueRefusal,
        }),
    });

    // Act
    let extracted = err_with_two.into_unconsumed_single_use_inputs();
    let parts = err_for_parts.into_parts();
    let empty_parts = err_empty.into_parts();

    // Assert
    assert_eq!(
        extracted,
        vec![
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_desc),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0xA1_u8; 16]),
                    },
                ))),
            }),
            build_public_single_use_wrapper(Default::default()),
        ]
    );
    for wrapper in extracted {
        let receipt = wrapper
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .expect("recovered SingleUseWrapper commits cleanly once");
        assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
    }

    let expected_parts = build_hashing_error_parts(HashingErrorPartsOverrides {
        disposition: Some(HashingDisposition::PreEffectFailure),
        cause: Some(HashingErrorCause::RefusalDetail(
            HashingRefusalDetail::UnselectedIdentifier {
                identifier: HashingIdentifier::Blake3Bao,
            },
        )),
        unconsumed_single_use_inputs: Some(vec![build_public_single_use_wrapper(
            Default::default(),
        )]),
    });
    assert_eq!(parts, expected_parts);
    for wrapper in parts.unconsumed_single_use_inputs {
        let receipt = wrapper
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .expect("SingleUseWrapper recovered via into_parts commits cleanly once");
        assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
    }

    let expected_empty_parts = build_hashing_error_parts(HashingErrorPartsOverrides {
        disposition: Some(HashingDisposition::ValueRefusal),
        cause: Some(HashingErrorCause::RefusalDetail(
            HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
        )),
        unconsumed_single_use_inputs: Some(Vec::new()),
    });
    assert_eq!(empty_parts, expected_empty_parts);
    assert!(empty_parts.unconsumed_single_use_inputs.is_empty());
} // into_unconsumed_single_use_inputs_and_into_parts_move_wrappers_once_for_commit

/// Covers: CR-02, BRANCH-DROP-UNRECOVERED-SCRUBS-SINGLE-USE-INPUTS
/// Contract: dropping an unrecovered HashingError or HashingErrorParts executes drop glue across all fields including unconsumed_single_use_inputs on both normal scope exit and panic unwind.
/// Arrange: a static atomic drop counter, a HashingError and a HashingErrorParts each carrying secret-backed and public SingleUseWrapper inputs alongside DropTrackingMemberError, and an unwind closure holding an unextracted HashingError.
/// Act: verify needs_drop invariants, drop the unrecovered HashingError, drop the unrecovered HashingErrorParts, and unwind a panicking scope holding an unrecovered HashingError via std::panic::catch_unwind.
/// Assert: SingleUseWrapper, HashingError, and HashingErrorParts all require drop, both arranged instances hold their two wrappers prior to drop, catch_unwind captures the panic, and the drop counter advances strictly from 0 to 1, 2, and 3 as each unrecovered instance drops.
#[test]
fn dropping_unrecovered_error_and_parts_invokes_drop_across_unconsumed_single_use_inputs() {
    static DROP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    // Arrange
    DROP_COUNTER.store(0, Ordering::SeqCst);
    let unrecovered_error = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(DropTrackingMemberError {
                counter: &DROP_COUNTER,
            }),
            unconsumed_single_use_inputs: vec![
                build_single_use_wrapper(Default::default()),
                build_public_single_use_wrapper(Default::default()),
            ],
        }),
    });
    let unrecovered_parts = build_hashing_error_parts(HashingErrorPartsOverrides {
        disposition: Some(HashingDisposition::PreEffectFailure),
        cause: Some(HashingErrorCause::MemberSource {
            member_identifier: HashingIdentifier::Blake3Bao,
            source: Box::new(DropTrackingMemberError {
                counter: &DROP_COUNTER,
            }),
        }),
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(Default::default()),
            build_public_single_use_wrapper(Default::default()),
        ]),
    });

    // Act
    let initial_error_wrapper_count = unrecovered_error.unconsumed_single_use_inputs().len();
    let initial_parts_wrapper_count = unrecovered_parts.unconsumed_single_use_inputs.len();
    let initial_drop_count = DROP_COUNTER.load(Ordering::SeqCst);
    drop(unrecovered_error);
    let after_error_drop = DROP_COUNTER.load(Ordering::SeqCst);
    drop(unrecovered_parts);
    let after_parts_drop = DROP_COUNTER.load(Ordering::SeqCst);
    let unwind_result = std::panic::catch_unwind(|| {
        let _unwound_error = build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(DropTrackingMemberError {
                    counter: &DROP_COUNTER,
                }),
                unconsumed_single_use_inputs: vec![build_single_use_wrapper(Default::default())],
            }),
        });
        panic!("simulated error unwind");
    });
    let after_unwind_drop = DROP_COUNTER.load(Ordering::SeqCst);

    // Assert
    assert!(std::mem::needs_drop::<
        boundary_wrappers::single_use_wrapper::SingleUseWrapper,
    >());
    assert!(std::mem::needs_drop::<HashingError>());
    assert!(std::mem::needs_drop::<HashingErrorParts>());
    assert_eq!(initial_error_wrapper_count, 2);
    assert_eq!(initial_parts_wrapper_count, 2);
    assert_eq!(initial_drop_count, 0);
    assert_eq!(after_error_drop, 1);
    assert_eq!(after_parts_drop, 2);
    assert!(unwind_result.is_err());
    assert_eq!(after_unwind_drop, 3);
} // dropping_unrecovered_error_and_parts_invokes_drop_across_unconsumed_single_use_inputs
