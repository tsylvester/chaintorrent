//! Unit tests proving closed-set `ALL`/`Ord`/`name`/`tag` ordering, narrowed operation widening, lease-authority and slot-subject projections, and [`ICredentialStorePort`] `dyn`-compatibility for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode,
    build_fencing_token,
};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind,
    DistinctWrappingKeySlotPairParamsOverrides, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeySlotLifecycleState,
    build_distinct_wrapping_key_slot_pair, build_wrapping_key_slot_id,
};
use crate::error::{
    CredentialStoreError, PreEffectCredentialStoreDisposition, PreEffectMemberErrorParams,
    PreEffectMemberErrorParamsOverrides, SyntheticCredentialStoreMemberError,
    SyntheticCredentialStoreMemberErrorOverrides, build_pre_effect_member_credential_store_error,
    build_synthetic_credential_store_member_error,
};

use super::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope,
    CredentialStoreInvocationEnvelopeKind, CredentialStoreLeaseAuthority,
    CredentialStoreLeaseAuthorityKind, CredentialStoreObservedSlotOverrides, CredentialStoreOutput,
    CredentialStorePortParams, CredentialStorePortPayload, CredentialStorePortPayloadOverrides,
    CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation,
    CredentialStoreSlotPresence, CredentialStoreSlotSubject, CredentialStoreSlotSubjectKind,
    ICredentialStorePort, SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
    SlotTransitionOperationKind, build_credential_store_input,
    build_credential_store_observed_slot, build_credential_store_port_params,
    build_credential_store_port_payload, build_credential_store_slot_inspect_params,
    build_credential_store_slot_inspect_payload,
};

fn assert_dyn_port_send_sync<T: Send + Sync + ?Sized>() {}

fn assert_send<T: Send>() {}

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    assert_send::<Pin<Box<dyn Future<Output = T> + Send + '_>>>();
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("synchronous probe port future resolves on first poll"),
    }
}

struct DispatchProbeCredentialStorePort {
    settled_token: FencingToken,
    member_failure: SyntheticCredentialStoreMemberError,
}

impl ICredentialStorePort for DispatchProbeCredentialStorePort {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let settled_token = self.settled_token;
        let member_failure = self.member_failure.clone();
        Box::pin(async move {
            match payload.envelope {
                CredentialStoreInvocationEnvelope::ResumeByKey => {
                    Ok(CredentialStoreOutput::new_single_slot_irreversible(
                        SingleSlotIrreversibleReceiptParams {
                            member_identifier: CredentialStoreIdentifier::MacosKeychain,
                            holder_principal: params.stage_plan_params.holder_principal().clone(),
                            operation: SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                            target_slot_id: params.stage_plan_params.primary_target_slot_id(),
                            wrapping_key_width: params.stage_plan_params.expected_width(),
                            settled_fencing_token: settled_token,
                        },
                    ))
                }
                CredentialStoreInvocationEnvelope::Fresh(input) => {
                    Err(CredentialStoreError::new_pre_effect_member_source(
                        PreEffectMemberErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                            operation_kind: params.stage_plan_params.operation_kind(),
                            member_identifier: CredentialStoreIdentifier::MacosKeychain,
                            source: Box::new(member_failure),
                            unconsumed_inputs: input.into_unconsumed_inputs(),
                        },
                    ))
                }
            }
        })
    }

    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        Box::pin(async move {
            Ok(CredentialStoreSlotInspection::new(
                CredentialStoreSlotInspectionParams {
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    holder_principal: params.holder_principal,
                    target_slot_id: params.target_slot_id,
                    fencing_token: payload.fencing_token,
                    observation: CredentialStoreSlotObservation::Absent,
                },
            ))
        })
    }
}

/// Covers: IW-04, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed set's ALL matches BTreeSet iteration order with strictly ascending Ord and nonzero tags 1..=N, and parameterized closed sets order deterministically by variant then fields.
/// Arrange: ALL arrays for all six unit closed sets plus parameterized sequences for CredentialStoreLeaseAuthority, CredentialStoreSlotSubject, and CredentialStoreSlotObservation.
/// Act: insert each sequence into a BTreeSet, check adjacent Ord comparisons, and check strictly ascending 1..=N tags.
/// Assert: BTreeSet iteration order equals declared ALL/variant order and tags are 1..=N without gaps or zero.
#[test]
fn closed_sets_and_parameterized_descriptors_order_canonically() {
    // Arrange
    let envelope_all = CredentialStoreInvocationEnvelopeKind::ALL;
    let lease_kind_all = CredentialStoreLeaseAuthorityKind::ALL;
    let single_op_all = SingleSlotIrreversibleOperationKind::ALL;
    let trans_op_all = SlotTransitionOperationKind::ALL;
    let subject_kind_all = CredentialStoreSlotSubjectKind::ALL;
    let presence_all = CredentialStoreSlotPresence::ALL;

    let token_one =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(1) });
    let token_two =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let lease_authorities = [
        CredentialStoreLeaseAuthority::AdapterManagedLease,
        CredentialStoreLeaseAuthority::CallerFencedLease {
            fencing_token: token_one,
        },
        CredentialStoreLeaseAuthority::CallerFencedLease {
            fencing_token: token_two,
        },
    ];
    let slot_a = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let slot_b = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let pair = build_distinct_wrapping_key_slot_pair(DistinctWrappingKeySlotPairParamsOverrides {
        origin_slot_id: Some(slot_a),
        target_slot_id: Some(slot_b),
    });
    let subjects = [
        CredentialStoreSlotSubject::SingleSlot {
            target_slot_id: slot_a,
        },
        CredentialStoreSlotSubject::SingleSlot {
            target_slot_id: slot_b,
        },
        CredentialStoreSlotSubject::Rotation { slot_pair: pair },
        CredentialStoreSlotSubject::Retirement { slot_pair: pair },
    ];
    let obs_provisional =
        build_credential_store_observed_slot(CredentialStoreObservedSlotOverrides {
            lifecycle_state: Some(WrappingKeySlotLifecycleState::Provisional),
            ..Default::default()
        });
    let obs_active = build_credential_store_observed_slot(CredentialStoreObservedSlotOverrides {
        lifecycle_state: Some(WrappingKeySlotLifecycleState::Active),
        ..Default::default()
    });
    let observations = [
        CredentialStoreSlotObservation::Absent,
        CredentialStoreSlotObservation::Occupied(obs_provisional),
        CredentialStoreSlotObservation::Occupied(obs_active),
    ];

    // Act
    let envelope_set: Vec<_> = envelope_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let lease_kind_set: Vec<_> = lease_kind_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let single_op_set: Vec<_> = single_op_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let trans_op_set: Vec<_> = trans_op_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let subject_kind_set: Vec<_> = subject_kind_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let presence_set: Vec<_> = presence_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let lease_auth_set: Vec<_> = lease_authorities
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let subject_set: Vec<_> = subjects
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let observation_set: Vec<_> = observations
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(envelope_set, envelope_all.to_vec());
    assert_eq!(lease_kind_set, lease_kind_all.to_vec());
    assert_eq!(single_op_set, single_op_all.to_vec());
    assert_eq!(trans_op_set, trans_op_all.to_vec());
    assert_eq!(subject_kind_set, subject_kind_all.to_vec());
    assert_eq!(presence_set, presence_all.to_vec());
    assert_eq!(lease_auth_set, lease_authorities.to_vec());
    assert_eq!(subject_set, subjects.to_vec());
    assert_eq!(observation_set, observations.to_vec());
    assert_eq!(
        envelope_all.map(CredentialStoreInvocationEnvelopeKind::tag),
        [1_u8, 2_u8]
    );
    assert_eq!(
        lease_kind_all.map(CredentialStoreLeaseAuthorityKind::tag),
        [1_u8, 2_u8]
    );
    assert_eq!(
        single_op_all.map(SingleSlotIrreversibleOperationKind::tag),
        [1_u8, 2_u8, 3_u8]
    );
    assert_eq!(
        trans_op_all.map(SlotTransitionOperationKind::tag),
        [1_u8, 2_u8]
    );
    assert_eq!(
        subject_kind_all.map(CredentialStoreSlotSubjectKind::tag),
        [1_u8, 2_u8, 3_u8]
    );
    assert_eq!(
        presence_all.map(CredentialStoreSlotPresence::tag),
        [1_u8, 2_u8]
    );
    assert!(
        lease_authorities
            .windows(2)
            .all(|pair_win| pair_win[0] < pair_win[1])
    );
    assert!(
        subjects
            .windows(2)
            .all(|pair_win| pair_win[0] < pair_win[1])
    );
    assert!(
        observations
            .windows(2)
            .all(|pair_win| pair_win[0] < pair_win[1])
    );
} // closed_sets_and_parameterized_descriptors_order_canonically

/// Covers: IW-04, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// Contract: every unit closed set exposes canonical lowercase snake-case name() spellings (agreeing with CredentialStoreOperationKind::name on narrowed operations) and distinct nonzero tags 1..=N.
/// Arrange: ALL arrays across all six unit closed sets.
/// Act: map each variant to its (name(), tag()) pair and compare narrowed operation names against CredentialStoreOperationKind::name.
/// Assert: every spelling and tag matches the declared canonical table and narrowed operation spellings match CredentialStoreOperationKind::name identically.
#[test]
fn closed_set_spellings_and_tags_match_canonical_tables() {
    // Arrange
    let envelope_all = CredentialStoreInvocationEnvelopeKind::ALL;
    let lease_kind_all = CredentialStoreLeaseAuthorityKind::ALL;
    let single_op_all = SingleSlotIrreversibleOperationKind::ALL;
    let trans_op_all = SlotTransitionOperationKind::ALL;
    let subject_kind_all = CredentialStoreSlotSubjectKind::ALL;
    let presence_all = CredentialStoreSlotPresence::ALL;

    // Act
    let envelope_pairs = envelope_all.map(|v| (v.name(), v.tag()));
    let lease_pairs = lease_kind_all.map(|v| (v.name(), v.tag()));
    let single_pairs = single_op_all.map(|v| (v.name(), v.tag(), v.into_operation_kind().name()));
    let trans_pairs = trans_op_all.map(|v| (v.name(), v.tag(), v.into_operation_kind().name()));
    let subject_pairs = subject_kind_all.map(|v| (v.name(), v.tag()));
    let presence_pairs = presence_all.map(|v| (v.name(), v.tag()));

    // Assert
    assert_eq!(envelope_pairs, [("fresh", 1_u8), ("resume_by_key", 2_u8)]);
    assert_eq!(
        lease_pairs,
        [
            ("adapter_managed_lease", 1_u8),
            ("caller_fenced_lease", 2_u8),
        ]
    );
    assert_eq!(
        single_pairs,
        [
            ("store_wrapping_key", 1_u8, "store_wrapping_key"),
            ("finalize_wrapping_key", 2_u8, "finalize_wrapping_key"),
            ("compensate_wrapping_key", 3_u8, "compensate_wrapping_key"),
        ]
    );
    assert_eq!(
        trans_pairs,
        [
            ("rotate_wrapping_key", 1_u8, "rotate_wrapping_key"),
            ("retire_wrapping_key", 2_u8, "retire_wrapping_key"),
        ]
    );
    assert_eq!(
        subject_pairs,
        [
            ("single_slot", 1_u8),
            ("rotation", 2_u8),
            ("retirement", 3_u8),
        ]
    );
    assert_eq!(presence_pairs, [("absent", 1_u8), ("occupied", 2_u8)]);
} // closed_set_spellings_and_tags_match_canonical_tables

/// Covers: IW-04, BRANCH-NARROWED-OPERATION-WIDENING-AND-STATE
/// Contract: SingleSlotIrreversibleOperationKind and SlotTransitionOperationKind widen to CredentialStoreOperationKind and project exact resulting_slot_state().
/// Arrange: ALL variants of SingleSlotIrreversibleOperationKind and SlotTransitionOperationKind.
/// Act: invoke into_operation_kind() and resulting_slot_state() across every variant.
/// Assert: widened operation kinds and resulting lifecycle states match the declaration table identically.
#[test]
fn narrowed_operation_kinds_widen_and_project_resulting_slot_state() {
    // Arrange
    let single_ops = SingleSlotIrreversibleOperationKind::ALL;
    let trans_ops = SlotTransitionOperationKind::ALL;

    // Act
    let single_proj = single_ops.map(|op| {
        let wide = op.into_operation_kind();
        (wide, op.resulting_slot_state(), wide.resulting_slot_state())
    });
    let trans_proj = trans_ops.map(|op| {
        let wide = op.into_operation_kind();
        (wide, op.resulting_slot_state(), wide.resulting_slot_state())
    });

    // Assert
    assert_eq!(
        single_proj,
        [
            (
                CredentialStoreOperationKind::StoreWrappingKey,
                WrappingKeySlotLifecycleState::Provisional,
                WrappingKeySlotLifecycleState::Provisional,
            ),
            (
                CredentialStoreOperationKind::FinalizeWrappingKey,
                WrappingKeySlotLifecycleState::Active,
                WrappingKeySlotLifecycleState::Active,
            ),
            (
                CredentialStoreOperationKind::CompensateWrappingKey,
                WrappingKeySlotLifecycleState::CompensatedRemoved,
                WrappingKeySlotLifecycleState::CompensatedRemoved,
            ),
        ]
    );
    assert_eq!(
        trans_proj,
        [
            (
                CredentialStoreOperationKind::RotateWrappingKey,
                WrappingKeySlotLifecycleState::Provisional,
                WrappingKeySlotLifecycleState::Provisional,
            ),
            (
                CredentialStoreOperationKind::RetireWrappingKey,
                WrappingKeySlotLifecycleState::Retired,
                WrappingKeySlotLifecycleState::Retired,
            ),
        ]
    );
} // narrowed_operation_kinds_widen_and_project_resulting_slot_state

/// Covers: IW-04, BRANCH-LEASE-AUTHORITY-PROJECTIONS
/// Contract: CredentialStoreLeaseAuthority projects AdapterManagedLease -> (AdapterManagedLease, None) and CallerFencedLease { fencing_token } -> (CallerFencedLease, Some(fencing_token)).
/// Arrange: AdapterManagedLease and CallerFencedLease with FencingToken(7).
/// Act: evaluate kind() and fencing_token() on both variants.
/// Assert: both projections match their exact expected tuples.
#[test]
fn lease_authority_projects_kind_and_optional_fencing_token() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(7) });
    let adapter = CredentialStoreLeaseAuthority::AdapterManagedLease;
    let caller = CredentialStoreLeaseAuthority::CallerFencedLease {
        fencing_token: token,
    };

    // Act
    let results = [
        (adapter.kind(), adapter.fencing_token()),
        (caller.kind(), caller.fencing_token()),
    ];

    // Assert
    assert_eq!(
        results,
        [
            (CredentialStoreLeaseAuthorityKind::AdapterManagedLease, None),
            (
                CredentialStoreLeaseAuthorityKind::CallerFencedLease,
                Some(token),
            ),
        ]
    );
} // lease_authority_projects_kind_and_optional_fencing_token

/// Covers: IW-04, BRANCH-SLOT-SUBJECT-PROJECTIONS-AND-ADMISSION
/// Contract: CredentialStoreSlotSubject projects kind, primary_target_slot_id, related_slot_id, and admits_operation_kind across all six CredentialStoreOperationKind variants for SingleSlot, Rotation, and Retirement.
/// Arrange: distinct origin [0x11; 64] and target [0x22; 64] slot IDs wrapped in SingleSlot, Rotation, and Retirement subjects.
/// Act: project kind, primary_target_slot_id, related_slot_id, and admits_operation_kind across CredentialStoreOperationKind::ALL for each subject.
/// Assert: SingleSlot admits Store/Load/Finalize/Compensate with related_slot_id None; Rotation targets target_slot_id with related origin and admits only RotateWrappingKey; Retirement targets origin_slot_id with related target and admits only RetireWrappingKey.
#[test]
fn slot_subject_projects_slots_and_operation_admission_exhaustively() {
    // Arrange
    let origin = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let target = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let pair = build_distinct_wrapping_key_slot_pair(DistinctWrappingKeySlotPairParamsOverrides {
        origin_slot_id: Some(origin),
        target_slot_id: Some(target),
    });
    let single = CredentialStoreSlotSubject::SingleSlot {
        target_slot_id: target,
    };
    let rotation = CredentialStoreSlotSubject::Rotation { slot_pair: pair };
    let retirement = CredentialStoreSlotSubject::Retirement { slot_pair: pair };

    // Act
    let single_admitted =
        CredentialStoreOperationKind::ALL.map(|op| single.admits_operation_kind(op));
    let rotation_admitted =
        CredentialStoreOperationKind::ALL.map(|op| rotation.admits_operation_kind(op));
    let retirement_admitted =
        CredentialStoreOperationKind::ALL.map(|op| retirement.admits_operation_kind(op));

    // Assert
    assert_eq!(single.kind(), CredentialStoreSlotSubjectKind::SingleSlot);
    assert_eq!(single.primary_target_slot_id(), target);
    assert_eq!(single.related_slot_id(), None);
    assert_eq!(single_admitted, [true, true, false, true, true, false]);

    assert_eq!(rotation.kind(), CredentialStoreSlotSubjectKind::Rotation);
    assert_eq!(rotation.primary_target_slot_id(), target);
    assert_eq!(rotation.related_slot_id(), Some(origin));
    assert_eq!(rotation_admitted, [false, false, true, false, false, false]);

    assert_eq!(
        retirement.kind(),
        CredentialStoreSlotSubjectKind::Retirement
    );
    assert_eq!(retirement.primary_target_slot_id(), origin);
    assert_eq!(retirement.related_slot_id(), Some(target));
    assert_eq!(
        retirement_admitted,
        [false, false, false, false, false, true]
    );
} // slot_subject_projects_slots_and_operation_admission_exhaustively

/// Covers: IW-04, CR-07
/// Contract: ICredentialStorePort is dyn-compatible behind Box<dyn ICredentialStorePort> and &dyn ICredentialStorePort, enforces Send + Sync, and dispatches invoke and inspect_slot returning direct Send futures preserving outputs, opaque member sources, and unconsumed single-use inputs.
/// Arrange: a DispatchProbeCredentialStorePort wrapped in Box<dyn ICredentialStorePort>, ResumeByKey and Fresh (carrying a 32-byte SingleUseWrapper) invoke payloads, and a slot-inspect request.
/// Act: dispatch invoke (ResumeByKey and Fresh) and inspect_slot through &dyn ICredentialStorePort and poll each returned Send future to completion.
/// Assert: dyn ICredentialStorePort satisfies Send + Sync, ResumeByKey returns the expected Provisional output, Fresh returns the expected outer CredentialStoreError downcasting SyntheticCredentialStoreMemberError and recovering the intact SingleUseWrapper, and inspect_slot returns the expected Absent inspection.
#[test]
fn credential_store_port_trait_is_dyn_compatible_and_send_sync() {
    // Arrange
    assert_dyn_port_send_sync::<dyn ICredentialStorePort>();
    assert_dyn_port_send_sync::<Box<dyn ICredentialStorePort>>();
    let settled_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(8) });
    let member_failure = build_synthetic_credential_store_member_error(
        SyntheticCredentialStoreMemberErrorOverrides {
            label: Some("simulated_pre_effect_keystore_locked"),
        },
    );
    let port: Box<dyn ICredentialStorePort> = Box::new(DispatchProbeCredentialStorePort {
        settled_token,
        member_failure: member_failure.clone(),
    });
    let port_ref: &dyn ICredentialStorePort = port.as_ref();
    let invoke_params = build_credential_store_port_params(Default::default());
    let resume_payload = build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
        envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let fresh_payload = build_credential_store_port_payload(Default::default());
    let expected_unconsumed =
        build_credential_store_input(Default::default()).into_unconsumed_inputs();
    let expected_error =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
            member_identifier: Some(CredentialStoreIdentifier::MacosKeychain),
            source: Some(Box::new(member_failure.clone())),
            unconsumed_inputs: Some(
                build_credential_store_input(Default::default()).into_unconsumed_inputs(),
            ),
        });
    let inspect_params = build_credential_store_slot_inspect_params(Default::default());
    let inspect_payload = build_credential_store_slot_inspect_payload(Default::default());

    // Act
    let resume_outcome = poll_ready(port_ref.invoke(invoke_params.clone(), resume_payload));
    let fresh_outcome = poll_ready(port_ref.invoke(invoke_params, fresh_payload));
    let inspect_outcome =
        poll_ready(port_ref.inspect_slot(inspect_params.clone(), inspect_payload));

    // Assert
    let resume_output = resume_outcome.expect("ResumeByKey probe invocation succeeds");
    assert!(resume_output.loaded_wrapping_key().is_none());
    assert_eq!(
        resume_output.slot_receipt().resulting_slot_state(),
        WrappingKeySlotLifecycleState::Provisional
    );
    assert_eq!(
        resume_output.slot_receipt().outcome_custody_mode(),
        OutputSlotCustodyMode::PublicMultiUse
    );
    assert_eq!(
        resume_output.slot_receipt().settled_fencing_token(),
        Some(settled_token)
    );

    let fresh_err = fresh_outcome.expect_err("Fresh probe invocation fails pre-effect");
    assert_eq!(fresh_err, expected_error);
    assert_eq!(
        fresh_err.member_source_as::<SyntheticCredentialStoreMemberError>(),
        Some(&member_failure)
    );
    assert_eq!(fresh_err.into_unconsumed_inputs(), expected_unconsumed);

    let inspection = inspect_outcome.expect("slot inspection probe succeeds");
    assert_eq!(
        inspection.member_identifier(),
        CredentialStoreIdentifier::MacosKeychain
    );
    assert_eq!(inspection.target_slot_id(), inspect_params.target_slot_id);
    assert_eq!(inspection.fencing_token(), inspect_payload.fencing_token);
    assert_eq!(inspection.presence(), CredentialStoreSlotPresence::Absent);
} // credential_store_port_trait_is_dyn_compatible_and_send_sync
