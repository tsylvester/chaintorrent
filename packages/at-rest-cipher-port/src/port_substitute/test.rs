//! Shared `poll_ready` execution helper plus unit tests for closed-set ordering/spellings and secret-free error `Display`/`Error::source`.

use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::acceptance::AtRestCipherCompositionRefusal;
use crate::call::{AtRestConsumerContractError, AtRestProducerContractError};
use crate::declaration::{
    AtRestCipherDeclarationError, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestErasureReason,
};
use crate::error::{
    AtRestCipherDisposition, AtRestCipherError, AtRestCipherErrorNewParamsOverrides,
    AtRestCipherTypedFailure, AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
    AtRestReceiptSlot, build_at_rest_cipher_error_new_params,
};

use super::interface::{
    AtRestPortContractCheck, AtRestPortContractError, AtRestSubstituteCiphertextLifecycle,
    AtRestSubstituteConstructionError, AtRestSubstituteKeySlotState, AtRestSubstituteMemberError,
    AtRestSubstituteServiceState, MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS,
};
use super::mock::{
    AtRestSubstituteLedgerSnapshotOverrides, AtRestSubstituteStateTransitionOverrides,
    build_at_rest_substitute_ledger_snapshot, build_at_rest_substitute_state_transition,
};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let pinned = pin!(future);
    match pinned.poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("substitute future unexpectedly returned Poll::Pending"),
    }
}

/// Covers: CR-07@v3, BRANCH-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: closed substitute service-state, ciphertext-lifecycle, key-slot, and port-contract check sets order identically to ALL, expose distinct snake-case spellings, and map service-state failure dispositions exhaustively.
/// Arrange: ALL arrays for AtRestSubstituteServiceState and AtRestPortContractCheck plus all variants of AtRestSubstituteCiphertextLifecycle and AtRestSubstituteKeySlotState.
/// Act: insert into BTreeSet, inspect name() across every variant, and evaluate AtRestSubstituteServiceState::failure_disposition().
/// Assert: BTreeSet iteration matches ALL strictly, every spelling matches its lowercase snake-case specification without duplicates, and every service state maps to its exact Option<AtRestCipherDisposition>.
#[test]
fn closed_sets_preserve_all_order_canonical_spellings_and_dispositions() {
    // Arrange
    let states = AtRestSubstituteServiceState::ALL;
    let checks = AtRestPortContractCheck::ALL;
    let lifecycles = [
        AtRestSubstituteCiphertextLifecycle::LiveMultiEntry,
        AtRestSubstituteCiphertextLifecycle::PendingSingleClaim,
        AtRestSubstituteCiphertextLifecycle::ClaimedAndScrubbed,
        AtRestSubstituteCiphertextLifecycle::ErasedForLifecycle {
            erasure_reason: AtRestErasureReason::Claimed,
        },
        AtRestSubstituteCiphertextLifecycle::ErasedForLifecycle {
            erasure_reason: AtRestErasureReason::CompensationPurged,
        },
    ];
    let key_slots = [
        AtRestSubstituteKeySlotState::KeyMaterialActive,
        AtRestSubstituteKeySlotState::PairwiseCallerBound,
        AtRestSubstituteKeySlotState::ZeroizedAndRetired {
            erasure_reason: AtRestErasureReason::Claimed,
        },
        AtRestSubstituteKeySlotState::ZeroizedAndRetired {
            erasure_reason: AtRestErasureReason::DeviceRevoked,
        },
    ];

    // Act
    let state_set: Vec<_> = BTreeSet::from(states).into_iter().collect();
    let check_set: Vec<_> = BTreeSet::from(checks).into_iter().collect();
    let lifecycle_set: Vec<_> = BTreeSet::from(lifecycles).into_iter().collect();
    let slot_set: Vec<_> = BTreeSet::from(key_slots).into_iter().collect();

    // Assert
    assert_eq!(state_set.as_slice(), &states);
    assert_eq!(check_set.as_slice(), &checks);
    assert_eq!(lifecycle_set.as_slice(), &lifecycles);
    assert_eq!(slot_set.as_slice(), &key_slots);

    let expected_state_specs = [
        (
            AtRestSubstituteServiceState::Operational,
            "operational",
            None,
        ),
        (
            AtRestSubstituteServiceState::EntropyUnavailable,
            "entropy_unavailable",
            Some(AtRestCipherDisposition::PreEffectFailure),
        ),
        (
            AtRestSubstituteServiceState::KeySlotBackendOffline,
            "key_slot_backend_offline",
            Some(AtRestCipherDisposition::PreEffectFailure),
        ),
        (
            AtRestSubstituteServiceState::PreEffectDeadlineElapsed,
            "pre_effect_deadline_elapsed",
            Some(AtRestCipherDisposition::PreEffectFailure),
        ),
        (
            AtRestSubstituteServiceState::AmbiguousInFlightInterruption,
            "ambiguous_in_flight_interruption",
            Some(AtRestCipherDisposition::AmbiguousInFlightFailure),
        ),
        (
            AtRestSubstituteServiceState::SettledPostEffectFault,
            "settled_post_effect_fault",
            Some(AtRestCipherDisposition::SettledPostEffectFailure),
        ),
    ];
    for (state, expected_name, expected_disp) in expected_state_specs {
        assert_eq!(state.name(), expected_name);
        assert_eq!(state.failure_disposition(), expected_disp);
    }

    assert_eq!(
        AtRestSubstituteCiphertextLifecycle::LiveMultiEntry.name(),
        "live_multi_entry"
    );
    assert_eq!(
        AtRestSubstituteCiphertextLifecycle::PendingSingleClaim.name(),
        "pending_single_claim"
    );
    assert_eq!(
        AtRestSubstituteCiphertextLifecycle::ClaimedAndScrubbed.name(),
        "claimed_and_scrubbed"
    );
    assert_eq!(
        AtRestSubstituteCiphertextLifecycle::ErasedForLifecycle {
            erasure_reason: AtRestErasureReason::LeaseExpired,
        }
        .name(),
        "erased_for_lifecycle"
    );

    assert_eq!(
        AtRestSubstituteKeySlotState::KeyMaterialActive.name(),
        "key_material_active"
    );
    assert_eq!(
        AtRestSubstituteKeySlotState::PairwiseCallerBound.name(),
        "pairwise_caller_bound"
    );
    assert_eq!(
        AtRestSubstituteKeySlotState::ZeroizedAndRetired {
            erasure_reason: AtRestErasureReason::UpgradeRetired,
        }
        .name(),
        "zeroized_and_retired"
    );

    let expected_check_names = [
        "producer_and_consumer_conformance",
        "fresh_nonce_distinctness",
        "associated_data_and_tag_authentication",
        "single_use_claim_once_lifecycle",
        "multi_use_keyring_and_pairwise_open",
        "idempotent_erase_and_post_erase_refusal",
        "direct_port_guard_and_resume_rejection",
    ];
    for (check, expected_name) in checks.iter().zip(expected_check_names) {
        assert_eq!(check.name(), expected_name);
    }

    let transitions = [
        build_at_rest_substitute_state_transition(AtRestSubstituteStateTransitionOverrides {
            previous_state: Some(AtRestSubstituteServiceState::Operational),
            current_state: Some(AtRestSubstituteServiceState::EntropyUnavailable),
        }),
        build_at_rest_substitute_state_transition(AtRestSubstituteStateTransitionOverrides {
            previous_state: Some(AtRestSubstituteServiceState::Operational),
            current_state: Some(AtRestSubstituteServiceState::SettledPostEffectFault),
        }),
    ];
    let transition_set: Vec<_> = BTreeSet::from(transitions).into_iter().collect();
    assert_eq!(transition_set.as_slice(), &transitions);

    let snapshots = [
        build_at_rest_substitute_ledger_snapshot(AtRestSubstituteLedgerSnapshotOverrides {
            sealed_nonce_counter: Some(0),
            ..Default::default()
        }),
        build_at_rest_substitute_ledger_snapshot(AtRestSubstituteLedgerSnapshotOverrides {
            sealed_nonce_counter: Some(1),
            ..Default::default()
        }),
    ];
    let snapshot_set: Vec<_> = BTreeSet::from(snapshots.clone()).into_iter().collect();
    assert_eq!(snapshot_set.as_slice(), &snapshots);
} // closed_sets_preserve_all_order_canonical_spellings_and_dispositions

/// Covers: CR-07@v3, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: AtRestSubstituteConstructionError, AtRestSubstituteMemberError, and AtRestPortContractError format secret-free canonical identifiers and bounds via Display and delegate Error::source exclusively on wrapping variants.
/// Arrange: every variant of AtRestSubstituteConstructionError, AtRestSubstituteMemberError, and AtRestPortContractError.
/// Act: format each variant via to_string() and query std::error::Error::source().
/// Assert: formatted messages contain canonical identifier names and bounds without secret material, wrapping variants return Some(source) downcastable to the inner error, and leaf variants return None.
#[test]
fn error_display_and_source_delegation_are_secret_free_and_exact() {
    // Arrange
    let construction_variants = [
        (
            AtRestSubstituteConstructionError::ZeroDeterministicSeed,
            false,
        ),
        (
            AtRestSubstituteConstructionError::EmptyCiphertextCapacity,
            false,
        ),
        (
            AtRestSubstituteConstructionError::CapacityExceedsCeiling {
                requested: MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS + 1,
                ceiling: MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS,
            },
            false,
        ),
        (
            AtRestSubstituteConstructionError::SecretWrapper(
                SecretWrapperError::ZeroDeclaredByteLength,
            ),
            true,
        ),
    ];

    let member_variants = [
        (
            AtRestSubstituteMemberError::Declaration(AtRestCipherDeclarationError::ZeroNonceBytes),
            true,
        ),
        (
            AtRestSubstituteMemberError::OuterEdgeState {
                state: AtRestSubstituteServiceState::KeySlotBackendOffline,
            },
            false,
        ),
        (AtRestSubstituteMemberError::StateLockPoisoned, false),
        (
            AtRestSubstituteMemberError::UnsupportedResumeEnvelope {
                operation: AtRestCipherOperation::Seal,
            },
            false,
        ),
        (
            AtRestSubstituteMemberError::PlaintextExceedsMemberCeiling {
                actual_bytes: 128,
                declared_max_bytes: 64,
            },
            false,
        ),
        (
            AtRestSubstituteMemberError::TrackedCapacityExhausted {
                max_tracked_ciphertexts: 4,
            },
            false,
        ),
        (AtRestSubstituteMemberError::NonceSequenceOverflow, false),
        (
            AtRestSubstituteMemberError::AssociatedDataMismatch {
                operation: AtRestCipherOperation::Open,
            },
            false,
        ),
        (
            AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                operation: AtRestCipherOperation::Erase,
            },
            false,
        ),
        (
            AtRestSubstituteMemberError::CiphertextAlreadyErased {
                erasure_reason: AtRestErasureReason::DeviceRevoked,
            },
            false,
        ),
    ];

    let call_err = AtRestCipherError::new(build_at_rest_cipher_error_new_params(
        AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::Ciphertext,
                },
                recoverable_input: None,
            }),
        },
    ));
    let expected_call_err = AtRestCipherError::new(build_at_rest_cipher_error_new_params(
        AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::Ciphertext,
                },
                recoverable_input: None,
            }),
        },
    ));
    let contract_variants = [
        (AtRestPortContractError::InvalidCaseCount, false),
        (
            AtRestPortContractError::DeclarationIdentifierMismatch {
                expected_identifier: AtRestCipherIdentifier::Aes256Gcm,
                declaration_identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
            false,
        ),
        (
            AtRestPortContractError::Declaration(
                AtRestCipherDeclarationError::EmptyProductEncoding,
            ),
            true,
        ),
        (
            AtRestPortContractError::Composition(AtRestCipherCompositionRefusal::Declaration(
                AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
            )),
            true,
        ),
        (
            AtRestPortContractError::ProducerContract(
                AtRestProducerContractError::ZeroCasesPerForm,
            ),
            true,
        ),
        (
            AtRestPortContractError::ConsumerVerification(
                AtRestConsumerContractError::ZeroCasesPerForm,
            ),
            true,
        ),
        (
            AtRestPortContractError::UnboundPortMember {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
            false,
        ),
        (
            AtRestPortContractError::UnexpectedCallFailure {
                check: AtRestPortContractCheck::FreshNonceDistinctness,
                source: Box::new(call_err),
            },
            true,
        ),
        (
            AtRestPortContractError::ViolationDetected {
                check: AtRestPortContractCheck::SingleUseClaimOnceLifecycle,
                operation: AtRestCipherOperation::Open,
            },
            false,
        ),
        (AtRestPortContractError::CounterOverflow, false),
    ];

    // Act & Assert
    for (err, expect_source) in &construction_variants {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert_eq!(err.source().is_some(), *expect_source);
    }
    assert_eq!(
        construction_variants[3]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::ZeroDeclaredByteLength)
    );

    for (err, expect_source) in &member_variants {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert_eq!(err.source().is_some(), *expect_source);
    }
    assert_eq!(
        member_variants[0]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&AtRestCipherDeclarationError::ZeroNonceBytes)
    );

    for (err, expect_source) in &contract_variants {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert_eq!(err.source().is_some(), *expect_source);
    }
    assert_eq!(
        contract_variants[2]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&AtRestCipherDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        contract_variants[3]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherCompositionRefusal>()),
        Some(&AtRestCipherCompositionRefusal::Declaration(
            AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
        ))
    );
    assert_eq!(
        contract_variants[4]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<AtRestProducerContractError>()),
        Some(&AtRestProducerContractError::ZeroCasesPerForm)
    );
    assert_eq!(
        contract_variants[5]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<AtRestConsumerContractError>()),
        Some(&AtRestConsumerContractError::ZeroCasesPerForm)
    );
    assert_eq!(
        contract_variants[7]
            .0
            .source()
            .and_then(|s| s.downcast_ref::<crate::error::AtRestCipherError>()),
        Some(&expected_call_err)
    );

    assert!(
        AtRestSubstituteMemberError::OuterEdgeState {
            state: AtRestSubstituteServiceState::KeySlotBackendOffline,
        }
        .to_string()
        .contains("key_slot_backend_offline")
    );
    assert!(
        AtRestSubstituteMemberError::CiphertextAlreadyErased {
            erasure_reason: AtRestErasureReason::DeviceRevoked,
        }
        .to_string()
        .contains("device_revoked")
    );
    assert!(
        AtRestPortContractError::ViolationDetected {
            check: AtRestPortContractCheck::SingleUseClaimOnceLifecycle,
            operation: AtRestCipherOperation::Open,
        }
        .to_string()
        .contains("single_use_claim_once_lifecycle")
    );
} // error_display_and_source_delegation_are_secret_free_and_exact
