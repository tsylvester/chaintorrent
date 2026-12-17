//! Unit tests for visible verified seeding archive snapshots (`SW-07`) over [`super::ISeedHostPort`].

#![allow(clippy::expect_used)]

use std::sync::Arc;

use crate::declaration::{
    SeedHostCapacitySnapshotOverrides, SeedHostCustodyAuditStatus, SeedHostCustodyState,
    SeedHostHoldingKind, SeedHostHoldingRecord, SeedHostHoldingRecordOverrides, SeedHostIdentifier,
    SeedHostInputOverrides, SeedHostInspectArchiveRequestOverrides, SeedHostInvocationEnvelope,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutputOverrides,
    SeedHostOutputPayload, SeedHostPlanParamsOverrides, build_seed_host_capacity_snapshot,
    build_seed_host_holding_record, build_seed_host_input, build_seed_host_inspect_archive_request,
    build_seed_host_output, build_seed_host_plan_params,
};

use super::test_challenges_and_archive::{
    TestPortDirective, TestSeedHostPort, TestSeedHostPortParams, poll_ready,
    refuse_invalid_invocation, require_fresh_operation,
};
use super::{
    ISeedHostPort, SeedHostPortParams, SeedHostPortParamsOverrides, SeedHostPortPayload,
    SeedHostPortPayloadOverrides, SeedHostPortReturn, build_seed_host_port_params,
    build_seed_host_port_payload,
};

pub(super) fn evaluate_archive_inspection(
    member_id: SeedHostIdentifier,
    params: SeedHostPortParams,
    payload: SeedHostPortPayload,
    raw_holdings: &[SeedHostHoldingRecord],
) -> SeedHostPortReturn {
    let input = require_fresh_operation(
        member_id,
        params,
        payload,
        SeedHostOperationKind::InspectArchive,
    )?;
    match input.payload() {
        SeedHostOperationPayload::InspectArchive(_) => {}
        SeedHostOperationPayload::PinCustody(_)
        | SeedHostOperationPayload::Settlement(_)
        | SeedHostOperationPayload::UpdateHoldingPolicy(_)
        | SeedHostOperationPayload::EvictVoluntary(_)
        | SeedHostOperationPayload::ChallengeCustody(_) => {
            return Err(refuse_invalid_invocation(
                member_id,
                params,
                input.into_single_use_ticket(),
            ));
        }
    }
    let visible_holdings: Vec<SeedHostHoldingRecord> = raw_holdings
        .iter()
        .filter(|holding| holding.custody_state().is_visible_in_archive())
        .cloned()
        .collect();
    let (obligated_bytes, obligated_count, voluntary_bytes, voluntary_count) = visible_holdings
        .iter()
        .fold(
            (0_u64, 0_u64, 0_u64, 0_u64),
            |(ob, oc, vb, vc), h| match h.holding_kind() {
                SeedHostHoldingKind::Obligated => (
                    ob.saturating_add(h.total_byte_length()),
                    oc.saturating_add(1),
                    vb,
                    vc,
                ),
                SeedHostHoldingKind::Voluntary => (
                    ob,
                    oc,
                    vb.saturating_add(h.total_byte_length()),
                    vc.saturating_add(1),
                ),
            },
        );
    let capacity_snapshot = build_seed_host_capacity_snapshot(SeedHostCapacitySnapshotOverrides {
        capacity_quota: Some(params.plan_params.capacity_quota()),
        eviction_policy: Some(params.plan_params.eviction_policy()),
        voluntary_policy: Some(params.plan_params.voluntary_policy()),
        obligated_bytes: Some(obligated_bytes),
        voluntary_bytes: Some(voluntary_bytes),
        total_held_bytes: Some(obligated_bytes.saturating_add(voluntary_bytes)),
        obligated_object_count: Some(obligated_count),
        voluntary_object_count: Some(voluntary_count),
    });
    Ok(build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::ArchiveSnapshot {
            holdings: visible_holdings,
        }),
        capacity_snapshot: Some(capacity_snapshot),
    }))
}

/// Covers: SW-07
/// Contract: invoking InspectArchive through dyn ISeedHostPort filters out Provisional and ResumingTransfer holdings and returns ArchiveSnapshot containing only archive-visible verified Ciphertext and Sidecar holdings alongside derived SeedHostCapacitySnapshot byte totals.
/// Arrange: an InspectArchive SeedHostPortParams, a Fresh InspectArchive SeedHostPortPayload, and an Arc<dyn ISeedHostPort> holding Provisional Obligated Ciphertext (262,144 bytes), VerifiedSeeding Obligated Ciphertext (131,072 bytes), ResumingTransfer Voluntary Sidecar (16,384 bytes), and VerifiedPaused Voluntary Sidecar (65,536 bytes).
/// Act: invoke port.invoke(params, payload) through Arc<dyn ISeedHostPort> and poll the returned SeedHostPortFuture to completion.
/// Assert: the resolved outcome reports InspectArchive operation_kind, two visible holdings matching [obligated_ciphertext, voluntary_sidecar], capacity byte totals (131,072 obligated, 65,536 voluntary, 196,608 total), and equals Ok(expected_output).
#[test]
fn dyn_seed_host_port_returns_visible_verified_archive_snapshot() {
    // Arrange
    let inspect_plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::InspectArchive),
        ..Default::default()
    });
    let params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(inspect_plan_params),
    });
    let inspect_request =
        build_seed_host_inspect_archive_request(SeedHostInspectArchiveRequestOverrides::default());
    let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
            SeedHostInputOverrides {
                payload: Some(SeedHostOperationPayload::InspectArchive(inspect_request)),
            },
        ))),
        ..Default::default()
    });
    let provisional_ciphertext = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        object_role: Some(SeedHostObjectRole::Ciphertext),
        total_byte_length: Some(262_144_u64),
        holding_kind: Some(SeedHostHoldingKind::Obligated),
        custody_state: Some(SeedHostCustodyState::Provisional),
        ..Default::default()
    });
    let obligated_ciphertext = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        object_role: Some(SeedHostObjectRole::Ciphertext),
        total_byte_length: Some(131_072_u64),
        holding_kind: Some(SeedHostHoldingKind::Obligated),
        custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
        audit_status: Some(Some(SeedHostCustodyAuditStatus::LocalOutboard)),
        ..Default::default()
    });
    let resuming_sidecar = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        object_role: Some(SeedHostObjectRole::Sidecar),
        total_byte_length: Some(16_384_u64),
        holding_kind: Some(SeedHostHoldingKind::Voluntary),
        custody_state: Some(SeedHostCustodyState::ResumingTransfer),
        ..Default::default()
    });
    let voluntary_sidecar = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        object_role: Some(SeedHostObjectRole::Sidecar),
        total_byte_length: Some(65_536_u64),
        holding_kind: Some(SeedHostHoldingKind::Voluntary),
        custody_state: Some(SeedHostCustodyState::VerifiedPaused),
        audit_status: Some(Some(SeedHostCustodyAuditStatus::DelegatedChallenge)),
        ..Default::default()
    });
    let port: Arc<dyn ISeedHostPort> = Arc::new(TestSeedHostPort::new(TestSeedHostPortParams {
        member_id: SeedHostIdentifier::Owned,
        directive: TestPortDirective::InspectArchiveHoldings {
            raw_holdings: vec![
                provisional_ciphertext,
                obligated_ciphertext.clone(),
                resuming_sidecar,
                voluntary_sidecar.clone(),
            ],
        },
    }));
    let expected_capacity_snapshot =
        build_seed_host_capacity_snapshot(SeedHostCapacitySnapshotOverrides {
            obligated_bytes: Some(131_072_u64),
            voluntary_bytes: Some(65_536_u64),
            total_held_bytes: Some(196_608_u64),
            obligated_object_count: Some(1_u64),
            voluntary_object_count: Some(1_u64),
            ..Default::default()
        });
    let expected_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::ArchiveSnapshot {
            holdings: vec![obligated_ciphertext.clone(), voluntary_sidecar.clone()],
        }),
        capacity_snapshot: Some(expected_capacity_snapshot),
    });

    // Act
    let outcome = poll_ready(port.invoke(params, payload));

    // Assert
    let resolved_output = outcome
        .as_ref()
        .expect("valid InspectArchive request resolves Ok(SeedHostOutput)");
    assert_eq!(
        resolved_output.operation_kind(),
        SeedHostOperationKind::InspectArchive
    );
    let returned_holdings = match resolved_output.payload() {
        SeedHostOutputPayload::ArchiveSnapshot { holdings } => Some(holdings.as_slice()),
        SeedHostOutputPayload::CustodyPinned { .. }
        | SeedHostOutputPayload::CustodyFinalized { .. }
        | SeedHostOutputPayload::CustodyCompensated { .. }
        | SeedHostOutputPayload::HoldingPolicyUpdated { .. }
        | SeedHostOutputPayload::VoluntaryEvicted { .. }
        | SeedHostOutputPayload::CustodyChallengeVerified { .. } => None,
    };
    let expected_visible_holdings = [obligated_ciphertext, voluntary_sidecar];
    assert_eq!(
        returned_holdings.map(<[SeedHostHoldingRecord]>::len),
        Some(2_usize)
    );
    assert_eq!(
        returned_holdings,
        Some(expected_visible_holdings.as_slice())
    );
    assert_eq!(
        (
            resolved_output.capacity_snapshot().obligated_bytes(),
            resolved_output.capacity_snapshot().voluntary_bytes(),
            resolved_output.capacity_snapshot().total_held_bytes(),
        ),
        (131_072_u64, 65_536_u64, 196_608_u64)
    );
    assert_eq!(outcome, Ok(expected_output));
} // dyn_seed_host_port_returns_visible_verified_archive_snapshot
