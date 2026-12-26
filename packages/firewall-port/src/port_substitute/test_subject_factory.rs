//! Unit tests covering [`super::FirewallSubstituteSubjectFactory`] subject preparation and lockstep virtual-clock control for [`super`].

use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    IdempotencyStoreSubstituteMemberError,
};

use crate::declaration::FirewallIdentifier;
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};

use super::super::{
    FirewallSubstituteState, IFirewallPortContractSubjectFactory,
    PrepareFirewallContractSubjectParams, PrepareFirewallContractSubjectPayload,
    build_firewall_substitute_subject_factory,
};
use super::test_harness::block_on_ready;

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-FACTORY-PREPARE-ZERO-INITIAL-TIMESTAMP, BRANCH-FACTORY-PREPARE-SUBJECT-VALID, BRANCH-FACTORY-CLOCK-ADVANCE-OVERFLOW, BRANCH-FACTORY-CLOCK-ADVANCE-SUCCESS
/// Contract: FirewallSubstituteSubjectFactory refuses zero timestamps with ValueRefusal/ReceiptFormRefusal(StagePlanParameters), prepares isolated subjects with lockstep clocks, advances both clocks atomically, and refuses clock overflow without partial advance.
/// Arrange: a validated FirewallSubstituteSubjectFactory.
/// Act: call prepare_firewall_contract_subject with 0 and valid timestamps, then advance the returned clock_driver normally and with u64::MAX.
/// Assert: 0 returns ValueRefusal/ReceiptFormRefusal(StagePlanParameters); valid preparation yields paired members and lockstep clock that advances cleanly and rejects u64::MAX with whole PreEffectFailure IdempotencyStoreError and downcast DeadlineArithmeticOverflow member source.
#[test]
fn subject_factory_prepares_isolated_subjects_and_drives_lockstep_clock() {
    // Arrange
    let factory = build_firewall_substitute_subject_factory(Default::default());

    // Act
    let zero_err = block_on_ready(factory.prepare_firewall_contract_subject(
        PrepareFirewallContractSubjectParams {
            initial_state: FirewallSubstituteState::Healthy,
            initial_unix_millis: 0,
        },
        PrepareFirewallContractSubjectPayload,
    ))
    .expect_err("zero initial timestamp refused");
    let prepared = block_on_ready(factory.prepare_firewall_contract_subject(
        PrepareFirewallContractSubjectParams {
            initial_state: FirewallSubstituteState::PrivilegeRefused,
            initial_unix_millis: 1_700_000_000_000,
        },
        PrepareFirewallContractSubjectPayload,
    ))
    .expect("valid subject prepared");
    let advanced_ts = prepared
        .clock_driver
        .advance_subject_clock(
            AdvancePortContractClockParams {
                delta_millis: 12_000,
            },
            AdvancePortContractClockPayload,
        )
        .expect("lockstep clock advance succeeds");
    let overflow_err = prepared
        .clock_driver
        .advance_subject_clock(
            AdvancePortContractClockParams {
                delta_millis: u64::MAX,
            },
            AdvancePortContractClockPayload,
        )
        .expect_err("lockstep clock overflow refused");

    // Assert
    assert_eq!(
        zero_err,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::StagePlanParameters,
            },
            unconsumed_presence_nonce: None,
        })
    );
    assert_eq!(prepared.current_unix_millis, 1_700_000_000_000);
    assert_eq!(
        prepared.registered_member.identifier(),
        FirewallIdentifier::Linux
    );
    assert_eq!(
        prepared.recovery_member.identifier(),
        FirewallIdentifier::Linux
    );
    assert_eq!(advanced_ts, 1_700_000_012_000);
    assert_eq!(
        overflow_err,
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::DeadlineArithmeticOverflow {
                    observed_at_unix_millis: 1_700_000_012_000,
                    duration_millis: u64::MAX,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        })
    );
    assert_eq!(
        overflow_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::DeadlineArithmeticOverflow {
                observed_at_unix_millis: 1_700_000_012_000,
                duration_millis: u64::MAX,
            }
        )
    );
} // subject_factory_prepares_isolated_subjects_and_drives_lockstep_clock
