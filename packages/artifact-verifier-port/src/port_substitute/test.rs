//! Unit tests and shared bounded async test harness for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    ArtifactVerifierIdentifier, TrustedSignerKeyIdConstructorParamsOverrides,
    build_trusted_signer_key_id,
};
use crate::error::{ArtifactVerifierError, ArtifactVerifierRecoveryAction};
use crate::port::{ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort};

use super::{
    ArtifactVerifierPortContractCaseGroup, ArtifactVerifierPortContractParamsOverrides,
    ArtifactVerifierPortContractSuccessReturnOverrides, ArtifactVerifierSubstituteMemberError,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    ArtifactVerifierSubstituteServiceMode, ArtifactVerifierSubstituteTransition,
    KeyFingerprintTrackingExpectation, build_artifact_verifier_port_contract_params,
    build_artifact_verifier_port_contract_success_return,
    build_artifact_verifier_substitute_member_error_params,
};

pub(super) const ACTIVE_SIGNER_BYTE: u8 = 0x22;
pub(super) const HISTORICAL_SIGNER_BYTE: u8 = 0x66;
pub(super) const REVOKED_SIGNER_BYTE: u8 = 0x77;
pub(super) const DEFAULT_SUITE_BYTE: u8 = 0x44;
const MAX_POLL_STEPS: usize = 8;

/// Polls any `Send` future synchronously to completion within bounded steps without waiting on real time.
pub(super) fn poll_send_future<F: Future + Send>(fut: F) -> F::Output {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&fut);
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for _ in 0..MAX_POLL_STEPS {
        match Pin::as_mut(&mut pinned).poll(&mut cx) {
            Poll::Ready(output) => {
                resolved = Some(output);
                break;
            }
            Poll::Pending => {}
        }
    }
    resolved.expect("test future must resolve within bounded poll steps")
}

/// Draws one deterministic value from a `proptest` strategy.
pub(super) fn sample_from_strategy<S: Strategy>(strategy: S) -> S::Value {
    let mut runner = TestRunner::deterministic();
    strategy
        .new_tree(&mut runner)
        .expect("deterministic proptest draw succeeds")
        .current()
}

/// Built inputs and expected refusal assertions for [`assert_verify_member_refusal`].
pub(super) struct VerifyMemberRefusalCheck<'a> {
    pub(super) case_name: &'a str,
    pub(super) port: &'a dyn IArtifactVerifierPort,
    pub(super) params: ArtifactVerifierPortParams,
    pub(super) payload: ArtifactVerifierPortPayload,
    pub(super) expected_error: ArtifactVerifierError,
    pub(super) expected_recovery: ArtifactVerifierRecoveryAction,
    pub(super) expected_member_error: ArtifactVerifierSubstituteMemberError,
    pub(super) expected_ticket: SingleUseWrapper,
}

/// Invokes `IArtifactVerifierPort::verify_artifact` and asserts whole outer `ArtifactVerifierError` equality, expected recovery action, reference-downcast `ArtifactVerifierSubstituteMemberError` equality, and by-value unconsumed `SingleUseWrapper` extraction.
pub(super) fn assert_verify_member_refusal(check: VerifyMemberRefusalCheck<'_>) {
    let err = poll_send_future(check.port.verify_artifact(check.params, check.payload))
        .expect_err("verify_artifact refusal case must return Err");
    assert_eq!(
        err, check.expected_error,
        "{}: outer error mismatch",
        check.case_name
    );
    assert_eq!(
        err.recovery_action(),
        check.expected_recovery,
        "{}: recovery action mismatch",
        check.case_name
    );
    assert_eq!(
        err.downcast_member_source_ref::<ArtifactVerifierSubstituteMemberError>(),
        Some(&check.expected_member_error),
        "{}: downcast member source mismatch",
        check.case_name
    );
    let recovered = err
        .split_unconsumed_single_use_ticket()
        .unconsumed_single_use_ticket
        .expect("refusal must preserve unconsumed SingleUseWrapper by move");
    assert_eq!(
        recovered, check.expected_ticket,
        "{}: recovered ticket mismatch",
        check.case_name
    );
}

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// Contract: derived Ord ranks every unit closed-set variant in strictly ascending ALL order and orders ArtifactVerifierSubstituteTransition, ArtifactVerifierPortContractParams, and ArtifactVerifierPortContractSuccessReturn deterministically in BTreeSet.
/// Arrange: ALL arrays across all three unit closed enums plus representative ordered values of transition, params, and success return.
/// Act: inspect adjacent pair ordering and insert reversed slices into BTreeSets.
/// Assert: every adjacent pair satisfies left < right and every BTreeSet iterates in exact declared ascending order.
#[test]
fn closed_sets_and_ordered_structs_follow_canonical_ascending_order() {
    // Arrange
    let transitions = [
        ArtifactVerifierSubstituteTransition::SetServiceMode {
            service_mode: ArtifactVerifierSubstituteServiceMode::Operational,
        },
        ArtifactVerifierSubstituteTransition::SetServiceMode {
            service_mode: ArtifactVerifierSubstituteServiceMode::ProcessBoundaryDeadlineElapsed,
        },
        ArtifactVerifierSubstituteTransition::RevokeSignerKey {
            signer_key_id: build_trusted_signer_key_id(
                TrustedSignerKeyIdConstructorParamsOverrides::default(),
            ),
        },
        ArtifactVerifierSubstituteTransition::RevokeArtifactDigest {
            artifact_sha512_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
        },
        ArtifactVerifierSubstituteTransition::AdvanceMinimumTransparencySequence {
            minimum_sequence: 5,
        },
        ArtifactVerifierSubstituteTransition::ClearTrackedExecutionKeys,
    ];
    let params_list = [
        build_artifact_verifier_port_contract_params(ArtifactVerifierPortContractParamsOverrides {
            verifier: Some(crate::declaration::ArtifactVerifierIdentifier::Sigstore),
            fingerprint_tracking: Some(KeyFingerprintTrackingExpectation::TracksSeenExecutionKeys),
        }),
        build_artifact_verifier_port_contract_params(ArtifactVerifierPortContractParamsOverrides {
            verifier: Some(crate::declaration::ArtifactVerifierIdentifier::Sigstore),
            fingerprint_tracking: Some(KeyFingerprintTrackingExpectation::StatelessAcrossCalls),
        }),
        build_artifact_verifier_port_contract_params(ArtifactVerifierPortContractParamsOverrides {
            verifier: Some(crate::declaration::ArtifactVerifierIdentifier::Authenticode),
            fingerprint_tracking: Some(KeyFingerprintTrackingExpectation::TracksSeenExecutionKeys),
        }),
    ];
    let returns_list = [
        build_artifact_verifier_port_contract_success_return(
            ArtifactVerifierPortContractSuccessReturnOverrides {
                historical_rotated_key_case_count: Some(1),
                ..Default::default()
            },
        ),
        build_artifact_verifier_port_contract_success_return(
            ArtifactVerifierPortContractSuccessReturnOverrides {
                historical_rotated_key_case_count: Some(2),
                ..Default::default()
            },
        ),
    ];

    // Act
    let modes_set: BTreeSet<_> = ArtifactVerifierSubstituteServiceMode::ALL
        .into_iter()
        .rev()
        .collect();
    let tracking_set: BTreeSet<_> = KeyFingerprintTrackingExpectation::ALL
        .into_iter()
        .rev()
        .collect();
    let groups_set: BTreeSet<_> = ArtifactVerifierPortContractCaseGroup::ALL
        .into_iter()
        .rev()
        .collect();
    let transitions_set: BTreeSet<_> = transitions.into_iter().rev().collect();
    let params_set: BTreeSet<_> = params_list.into_iter().rev().collect();
    let returns_set: BTreeSet<_> = returns_list.into_iter().rev().collect();

    // Assert
    for pair in ArtifactVerifierSubstituteServiceMode::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in KeyFingerprintTrackingExpectation::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in ArtifactVerifierPortContractCaseGroup::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        modes_set.into_iter().collect::<Vec<_>>(),
        ArtifactVerifierSubstituteServiceMode::ALL.to_vec()
    );
    assert_eq!(
        tracking_set.into_iter().collect::<Vec<_>>(),
        KeyFingerprintTrackingExpectation::ALL.to_vec()
    );
    assert_eq!(
        groups_set.into_iter().collect::<Vec<_>>(),
        ArtifactVerifierPortContractCaseGroup::ALL.to_vec()
    );
    assert_eq!(
        transitions_set.into_iter().collect::<Vec<_>>(),
        transitions.to_vec()
    );
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        params_list.to_vec()
    );
    assert_eq!(
        returns_set.into_iter().collect::<Vec<_>>(),
        returns_list.to_vec()
    );
} // closed_sets_and_ordered_structs_follow_canonical_ascending_order

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// Contract: name(self) maps every closed variant of ArtifactVerifierSubstituteServiceMode, KeyFingerprintTrackingExpectation, and ArtifactVerifierPortContractCaseGroup to its distinct canonical snake-case spelling.
/// Arrange: ALL variants of all three closed enums paired with expected canonical snake-case strings.
/// Act: collect name(self) across each enum's ALL array.
/// Assert: every spelling matches its declared snake-case string and all spellings within each enum are distinct.
#[test]
fn substitute_closed_identifiers_map_to_distinct_canonical_spellings() {
    // Arrange
    let expected_modes = [
        "operational",
        "verifier_runtime_unavailable",
        "process_boundary_deadline_elapsed",
    ];
    let expected_tracking = ["tracks_seen_execution_keys", "stateless_across_calls"];
    let expected_groups = [
        "historical_rotated_key",
        "revoked_or_expired_signer",
        "forged_or_tampered_artifact",
        "idempotent_key_replay",
        "outer_edge_pre_effect_failure",
    ];

    // Act
    let actual_modes: Vec<&str> = ArtifactVerifierSubstituteServiceMode::ALL
        .into_iter()
        .map(ArtifactVerifierSubstituteServiceMode::name)
        .collect();
    let actual_tracking: Vec<&str> = KeyFingerprintTrackingExpectation::ALL
        .into_iter()
        .map(KeyFingerprintTrackingExpectation::name)
        .collect();
    let actual_groups: Vec<&str> = ArtifactVerifierPortContractCaseGroup::ALL
        .into_iter()
        .map(ArtifactVerifierPortContractCaseGroup::name)
        .collect();

    // Assert
    assert_eq!(actual_modes, expected_modes);
    assert_eq!(
        actual_modes.iter().copied().collect::<BTreeSet<_>>().len(),
        expected_modes.len()
    );
    assert_eq!(actual_tracking, expected_tracking);
    assert_eq!(
        actual_tracking
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        expected_tracking.len()
    );
    assert_eq!(actual_groups, expected_groups);
    assert_eq!(
        actual_groups.iter().copied().collect::<BTreeSet<_>>().len(),
        expected_groups.len()
    );
} // substitute_closed_identifiers_map_to_distinct_canonical_spellings

/// Covers: S30@v3, BRANCH-MEMBER-ERROR-NEW-AND-ACCESSORS
/// Contract: ArtifactVerifierSubstituteMemberError::new binds verifier and reason into private fields infallibly and exposes them via verifier() and reason().
/// Arrange: ArtifactVerifierSubstituteMemberErrorParams for Authenticode with ForgedSignatureBundle.
/// Act: construct ArtifactVerifierSubstituteMemberError::new and inspect verifier() and reason().
/// Assert: verifier() equals Authenticode and reason() borrows &ForgedSignatureBundle.
#[test]
fn member_error_new_binds_verifier_and_reason_infallibly() {
    // Arrange
    let params = build_artifact_verifier_substitute_member_error_params(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::Authenticode),
            reason: Some(ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle),
        },
    );

    // Act
    let err = ArtifactVerifierSubstituteMemberError::new(params);

    // Assert
    assert_eq!(err.verifier(), ArtifactVerifierIdentifier::Authenticode);
    assert_eq!(
        err.reason(),
        &ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle
    );
} // member_error_new_binds_verifier_and_reason_infallibly
