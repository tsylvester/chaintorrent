//! Unit tests covering [`super::LifecycleSubstituteSubjectFactory`], [`super::ILifecyclePortContractClock`], and [`super::ILifecyclePortContractFaultInjector`] conformance for [`super`].

use std::error::Error;

use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};

use crate::port_substitute::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    ApplyLifecycleContractFaultParams, ApplyLifecycleContractFaultPayload,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, ILifecyclePortContractSubjectFactory,
    LifecycleHostUnitKeyOverrides, LifecyclePortContractFaultMode, LifecycleSubstituteMemberError,
    PrepareLifecycleContractSubjectParams, PrepareLifecycleContractSubjectPayload,
    build_lifecycle_host_unit_key, build_lifecycle_substitute_subject_factory,
};

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-FACTORY-PREPARE-ZERO-INITIAL-TIMESTAMP, BRANCH-FACTORY-PREPARE-SUBJECT-SUCCESS, BRANCH-CONTRACT-CLOCK-ADVANCE-OVERFLOW, BRANCH-CONTRACT-CLOCK-ADVANCE-SUCCESS, BRANCH-CONTRACT-FAULT-INJECTOR-APPLY
/// Contract: LifecycleSubstituteSubjectFactory refuses zero initial timestamp, prepares isolated primary+competing subjects, advances subject clocks (or reports DeadlineArithmeticOverflow), and applies all eight fault modes.
/// Arrange: a validated LifecycleSubstituteSubjectFactory and a host unit key.
/// Act: call prepare_lifecycle_contract_subject with 0 and valid timestamp, advance clock normally and with u64::MAX overflow, and apply every LifecyclePortContractFaultMode variant.
/// Assert: zero timestamp returns exact ValueRefusal ReceiptFormRefusal(Command), valid subject exposes Some(fault_injector), clock advances and refuses overflow with exact PreEffectFailure + DeadlineArithmeticOverflow, and all eight fault modes return active_fault_mode.
#[test]
fn subject_factory_clock_and_fault_injector_conform_to_contract() -> Result<(), Box<dyn Error>> {
    // Arrange
    let factory = build_lifecycle_substitute_subject_factory(Default::default());
    let unit = build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default());

    // Act
    let zero_err = factory
        .prepare_lifecycle_contract_subject(
            PrepareLifecycleContractSubjectParams {
                initial_unix_millis: 0,
            },
            PrepareLifecycleContractSubjectPayload,
        )
        .err()
        .ok_or("zero initial timestamp refused")?;
    let subject = factory.prepare_lifecycle_contract_subject(
        PrepareLifecycleContractSubjectParams {
            initial_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
        },
        PrepareLifecycleContractSubjectPayload,
    )?;
    let advanced = subject.clock_driver.advance_subject_clock(
        AdvanceLifecycleContractClockParams { delta_millis: 750 },
        AdvanceLifecycleContractClockPayload,
    )?;
    let overflow_err = subject
        .clock_driver
        .advance_subject_clock(
            AdvanceLifecycleContractClockParams {
                delta_millis: u64::MAX,
            },
            AdvanceLifecycleContractClockPayload,
        )
        .err()
        .ok_or("u64::MAX overflows")?;
    let injector = subject
        .fault_injector
        .as_ref()
        .ok_or("substitute provides fault injector")?;
    let mut applied_modes = Vec::new();
    for mode in LifecyclePortContractFaultMode::ALL {
        let applied = injector.apply_subject_fault(
            ApplyLifecycleContractFaultParams { fault_mode: mode },
            ApplyLifecycleContractFaultPayload {
                target_unit: if mode
                    == LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation
                {
                    Some(unit.clone())
                } else {
                    None
                },
            },
        )?;
        applied_modes.push(applied.active_fault_mode);
    }

    // Assert
    assert_eq!(
        *zero_err,
        LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::PreCustodyRefusal {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: LifecycleReceiptSlot::Command,
                },
                unconsumed_authorization: None,
            },
        })
    );
    assert_eq!(
        subject.current_unix_millis,
        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS
    );
    assert_eq!(
        advanced,
        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.saturating_add(750)
    );
    assert_eq!(
        *overflow_err,
        LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                member_source: Box::new(
                    LifecycleSubstituteMemberError::DeadlineArithmeticOverflow {
                        current_unix_millis: advanced,
                        duration_millis: u64::MAX,
                    }
                ),
                unconsumed_authorization: None,
            },
        })
    );
    assert_eq!(
        overflow_err.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::DeadlineArithmeticOverflow {
                current_unix_millis: advanced,
                duration_millis: u64::MAX,
            }
        )
    );
    assert_eq!(
        applied_modes.as_slice(),
        LifecyclePortContractFaultMode::ALL.as_slice()
    );
    Ok(())
} // subject_factory_clock_and_fault_injector_conform_to_contract
