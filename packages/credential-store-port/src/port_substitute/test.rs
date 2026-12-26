//! Unit test suite root, shared synchronous future poller, and closed-set ordering, identifier spelling/tag, and error size-bound tests for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::call::{MAX_CONTRACT_SAMPLE_COUNT, MIN_CONTRACT_SAMPLE_COUNT};
use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
};

use super::interface::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    AdvanceCredentialStoreSubstituteClockParams, AdvanceCredentialStoreSubstituteClockPayload,
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractReport, CredentialStorePortContractRunnerParams,
    CredentialStorePortContractRunnerPayload, CredentialStoreSubstituteClockAdvanced,
    CredentialStoreSubstituteControlError, CredentialStoreSubstituteMemberError,
    CredentialStoreSubstituteSetupError, CredentialStoreSubstituteSnapshot,
    CredentialStoreSubstituteState, CredentialStoreSubstituteStateTransitioned,
    InspectCredentialStoreSubstituteSnapshotParams,
    InspectCredentialStoreSubstituteSnapshotPayload, MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES,
    MAX_PORT_CONTRACT_SAMPLE_COUNT, MIN_PORT_CONTRACT_SAMPLE_COUNT,
    PrepareCredentialStoreContractSubjectParams, PrepareCredentialStoreContractSubjectPayload,
    ScopeCredentialStoreSubstituteParams, ScopeCredentialStoreSubstitutePayload,
    TransitionCredentialStoreSubstituteStateParams,
    TransitionCredentialStoreSubstituteStatePayload,
};
use super::interface_contract::{PolledReadyReturn, SubstituteUnitTestReturn};

pub(super) fn poll_ready<F: Future>(future: F) -> PolledReadyReturn<F::Output> {
    let mut boxed = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match boxed.as_mut().poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => Err("expected ready future, got Poll::Pending".to_owned()),
    }
}

pub(super) fn make_principal(fill: u8) -> Result<PrincipalId, Box<dyn Error>> {
    Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })?)
}

pub(super) fn make_slot_id(fill: u8) -> Result<WrappingKeySlotId, Box<dyn Error>> {
    Ok(WrappingKeySlotId::try_new(
        WrappingKeySlotIdConstructorParams {
            bytes: [fill; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
        },
    )?)
}

pub(super) fn make_single_use_key(
    width: WrappingKeyWidthClass,
    bytes: Vec<u8>,
) -> Result<SingleUseWrapper, Box<dyn Error>> {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: bytes,
    })?;
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: width.single_use_form_descriptor(),
            material: SingleUseMaterial::Secret(secret),
        },
    )?)
}

pub(super) fn make_dummy_idempotency_error() -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_receipt_refusal(PreCustodyReceiptRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
            ScopedReceiptFormRefusalParams {
                target: OperationScopedReceiptSlot::Universal {
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                },
                declaration_error: None,
            },
        ),
        unconsumed_single_use_slots: Vec::new(),
    })
}

pub(super) fn make_dummy_cred_error() -> CredentialStoreError {
    CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
        operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
    })
}

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: CredentialStoreSubstituteState::ALL, CredentialStorePortContractCheck::ALL, and all ordered control/harness/runner structs order deterministically under Ord and BTreeSet.
/// Arrange: reversed ALL slices and adjacent pairs of ordered control, snapshot, harness, and runner structs.
/// Act: collect into BTreeSet and evaluate Ord comparisons across adjacent pairs.
/// Assert: BTreeSet iteration matches ALL verbatim with strictly ascending tags and all struct pairs order strictly as declared.
#[test]
fn closed_set_order_and_ordered_structs_follow_canonical_ord() -> SubstituteUnitTestReturn {
    // Arrange
    let states_rev: Vec<CredentialStoreSubstituteState> = CredentialStoreSubstituteState::ALL
        .into_iter()
        .rev()
        .collect();
    let checks_rev: Vec<CredentialStorePortContractCheck> = CredentialStorePortContractCheck::ALL
        .into_iter()
        .rev()
        .collect();
    let p1 = make_principal(0x11)?;
    let p2 = make_principal(0x22)?;

    // Act
    let states_sorted: Vec<CredentialStoreSubstituteState> = states_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let checks_sorted: Vec<CredentialStorePortContractCheck> = checks_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        states_sorted.as_slice(),
        CredentialStoreSubstituteState::ALL.as_slice()
    );
    assert_eq!(
        checks_sorted.as_slice(),
        CredentialStorePortContractCheck::ALL.as_slice()
    );
    assert!(
        CredentialStoreSubstituteState::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        CredentialStorePortContractCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert_eq!(MIN_PORT_CONTRACT_SAMPLE_COUNT, MIN_CONTRACT_SAMPLE_COUNT);
    assert_eq!(MAX_PORT_CONTRACT_SAMPLE_COUNT, MAX_CONTRACT_SAMPLE_COUNT);
    assert!(
        ScopeCredentialStoreSubstituteParams {
            confined_holder_scope: crate::declaration::CredentialStoreHolderScope::try_new(
                crate::declaration::CredentialStoreHolderScopeConstructorParams {
                    keystore_namespace: "a".to_owned(),
                    authorized_principals: BTreeSet::from([p1.clone()]),
                }
            )?,
        } < ScopeCredentialStoreSubstituteParams {
            confined_holder_scope: crate::declaration::CredentialStoreHolderScope::try_new(
                crate::declaration::CredentialStoreHolderScopeConstructorParams {
                    keystore_namespace: "b".to_owned(),
                    authorized_principals: BTreeSet::from([p2.clone()]),
                }
            )?,
        }
    );
    assert_eq!(
        ScopeCredentialStoreSubstitutePayload {},
        ScopeCredentialStoreSubstitutePayload::default()
    );
    assert!(
        TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::Healthy,
        } < TransitionCredentialStoreSubstituteStateParams {
            target_state: CredentialStoreSubstituteState::KeychainLocked,
        }
    );
    assert_eq!(
        TransitionCredentialStoreSubstituteStatePayload {},
        TransitionCredentialStoreSubstituteStatePayload::default()
    );
    assert!(
        CredentialStoreSubstituteStateTransitioned {
            previous_state: CredentialStoreSubstituteState::Healthy,
            active_state: CredentialStoreSubstituteState::KeychainLocked,
        } < CredentialStoreSubstituteStateTransitioned {
            previous_state: CredentialStoreSubstituteState::Healthy,
            active_state: CredentialStoreSubstituteState::PostSettlementFailure,
        }
    );
    assert!(
        AdvanceCredentialStoreSubstituteClockParams { delta_millis: 1 }
            < AdvanceCredentialStoreSubstituteClockParams { delta_millis: 2 }
    );
    assert_eq!(
        AdvanceCredentialStoreSubstituteClockPayload {},
        AdvanceCredentialStoreSubstituteClockPayload::default()
    );
    assert!(
        CredentialStoreSubstituteClockAdvanced {
            previous_unix_millis: 10,
            current_unix_millis: 11,
        } < CredentialStoreSubstituteClockAdvanced {
            previous_unix_millis: 10,
            current_unix_millis: 12,
        }
    );
    assert!(
        InspectCredentialStoreSubstituteSnapshotParams {
            principal_filter: None,
        } < InspectCredentialStoreSubstituteSnapshotParams {
            principal_filter: Some(p1),
        }
    );
    assert_eq!(
        InspectCredentialStoreSubstituteSnapshotPayload {},
        InspectCredentialStoreSubstituteSnapshotPayload::default()
    );
    assert!(
        CredentialStoreSubstituteSnapshot {
            identifier: CredentialStoreIdentifier::MacosKeychain,
            keystore_namespace: "a".to_owned(),
            active_state: CredentialStoreSubstituteState::Healthy,
            current_unix_millis: 1,
            provisional_slot_count: 0,
            active_slot_count: 0,
            compensated_removed_slot_count: 0,
            retired_slot_count: 0,
            active_sealed_key_count: 0,
            erased_sealed_key_count: 0,
        } < CredentialStoreSubstituteSnapshot {
            identifier: CredentialStoreIdentifier::WindowsDpapi,
            keystore_namespace: "a".to_owned(),
            active_state: CredentialStoreSubstituteState::Healthy,
            current_unix_millis: 1,
            provisional_slot_count: 0,
            active_slot_count: 0,
            compensated_removed_slot_count: 0,
            retired_slot_count: 0,
            active_sealed_key_count: 0,
            erased_sealed_key_count: 0,
        }
    );
    assert!(
        AdvanceCredentialStoreContractClockParams { delta_millis: 1 }
            < AdvanceCredentialStoreContractClockParams { delta_millis: 2 }
    );
    assert_eq!(
        AdvanceCredentialStoreContractClockPayload {},
        AdvanceCredentialStoreContractClockPayload::default()
    );
    assert!(
        PrepareCredentialStoreContractSubjectParams {
            initial_unix_millis: 1,
            confined_holder_scope: None,
        } < PrepareCredentialStoreContractSubjectParams {
            initial_unix_millis: 2,
            confined_holder_scope: None,
        }
    );
    assert_eq!(
        PrepareCredentialStoreContractSubjectPayload {},
        PrepareCredentialStoreContractSubjectPayload::default()
    );
    assert!(
        CredentialStorePortContractRunnerParams {
            sample_count_per_form: 1,
            initial_unix_millis: 1,
        } < CredentialStorePortContractRunnerParams {
            sample_count_per_form: 2,
            initial_unix_millis: 1,
        }
    );
    assert!(
        CredentialStorePortContractRunnerPayload {
            deterministic_seed: [0x01; 32],
        } < CredentialStorePortContractRunnerPayload {
            deterministic_seed: [0x02; 32],
        }
    );
    assert!(
        CredentialStorePortContractReport {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            verified_check_count: 8,
            cases_verified: 10,
        } < CredentialStorePortContractReport {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            verified_check_count: 8,
            cases_verified: 11,
        }
    );
    Ok(())
} // closed_set_order_and_ordered_structs_follow_canonical_ord

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-TAG
/// Contract: Every CredentialStoreSubstituteState and CredentialStorePortContractCheck variant maps to its exact canonical snake-case spelling and distinct nonzero u8 tag.
/// Arrange: complete ALL arrays for both closed enums.
/// Act: project (name(), tag()) tuples for all variants.
/// Assert: tuples match exact declared names and tags 1..=7 and 1..=8.
#[test]
fn closed_identifier_spellings_and_nonzero_tags_are_total_and_distinct() -> SubstituteUnitTestReturn
{
    // Arrange
    let states = CredentialStoreSubstituteState::ALL;
    let checks = CredentialStorePortContractCheck::ALL;

    // Act
    let state_pairs = states.map(|s| (s.name(), s.tag()));
    let check_pairs = checks.map(|c| (c.name(), c.tag()));

    // Assert
    assert_eq!(
        state_pairs,
        [
            ("healthy", 1_u8),
            ("keychain_locked", 2_u8),
            ("backend_unavailable_pre_custody", 3_u8),
            ("access_control_refused_pre_custody", 4_u8),
            ("ambiguous_before_keystore_mutation", 5_u8),
            ("ambiguous_after_keystore_mutation", 6_u8),
            ("post_settlement_failure", 7_u8),
        ]
    );
    assert_eq!(
        check_pairs,
        [
            ("producer_and_consumer_baseline_conformance", 1_u8),
            ("holder_scope_confinement_and_principal_isolation", 2_u8),
            (
                "provisional_write_finalize_load_and_compensate_lifecycle",
                3_u8
            ),
            (
                "distinct_slot_rotation_rollback_and_verified_retirement",
                4_u8
            ),
            ("non_secret_slot_inspection_and_fencing_enforcement", 5_u8),
            (
                "live_lease_conflict_key_payload_mismatch_and_pre_effect_recovery",
                6_u8
            ),
            (
                "lapsed_lease_reconcile_reexecute_and_observed_applied",
                7_u8
            ),
            (
                "observed_conflict_data_only_settlement_and_fencing_escalation",
                8_u8
            ),
        ]
    );
    Ok(())
} // closed_identifier_spellings_and_nonzero_tags_are_total_and_distinct

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-SUBSTITUTE-ERROR-SIZE-UNDER-128-BYTES
/// Contract: Every owned error enum in port_substitute is strictly smaller than MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES (128).
/// Arrange: all four owned error enum types and the 128-byte upper bound constant.
/// Act: evaluate std::mem::size_of on each error enum.
/// Assert: each size is strictly < 128 bytes.
#[test]
fn owned_error_enums_stay_strictly_under_128_bytes() -> SubstituteUnitTestReturn {
    // Arrange
    let limit = MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES;

    // Act
    let setup_bytes = std::mem::size_of::<CredentialStoreSubstituteSetupError>();
    let control_bytes = std::mem::size_of::<CredentialStoreSubstituteControlError>();
    let member_bytes = std::mem::size_of::<CredentialStoreSubstituteMemberError>();
    let contract_bytes = std::mem::size_of::<CredentialStorePortContractError>();

    // Assert
    assert!(setup_bytes < limit);
    assert!(control_bytes < limit);
    assert!(member_bytes < limit);
    assert!(contract_bytes < limit);
    Ok(())
} // owned_error_enums_stay_strictly_under_128_bytes
