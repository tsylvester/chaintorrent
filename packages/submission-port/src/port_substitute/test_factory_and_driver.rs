//! Unit tests covering [`super::super::SubmissionSubstituteSubjectFactory::prepare_port_contract_subject`] and [`super::super::ISubmissionPortContractDriver`] controls.

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    MAX_SPONSOR_UNITS, SubmissionFinalityMode, SubmissionIdentifier, SubmissionSlotIdentifier,
    build_submission_plan_parameters,
};
use crate::error::{
    PreEffectRecoveryAction, PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SubmissionError, SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams, ValueRefusalRecoveryAction,
};
use crate::port::SubmissionPortParams;

use super::super::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractConfirmationParams, AdvancePortContractConfirmationPayload,
    ISubmissionPortContractSubjectFactory, PrepareSubmissionContractSubjectParams,
    PrepareSubmissionContractSubjectPayload, SubmissionConfirmationMode,
    SubmissionSubstituteMemberError, SubmissionSubstituteSubjectFactoryConstructorParamsOverrides,
    build_submission_substitute_subject_factory,
};
use super::fixtures::{
    TEST_INITIAL_UNIX_MILLIS, block_on_test, build_base_intent_and_dedup, build_fresh_payload,
    build_sponsored_declaration, build_valid_tls_profile,
};

/// Covers: LC-13@v2, RO-01@v2, RO-02@v2, XA-03@v2, BRANCH-FACTORY-PREPARE-REFUSED, BRANCH-FACTORY-PREPARE-VALID, BRANCH-DRIVER-ADVANCE-CONFIRMATION, BRANCH-DRIVER-ADVANCE-CLOCK
/// Contract: SubmissionSubstituteSubjectFactory::prepare_port_contract_subject refuses zero timestamps and illegal budget overrides via ValueRefusal ReceiptFormRefusal, spawns isolated Healthy subjects on valid input, and ISubmissionPortContractDriver maps confirmation/clock successes and failures onto typed SubmissionError sources.
/// Arrange: SelfFunded and Sponsored SubmissionSubstituteSubjectFactory instances.
/// Act: call prepare_port_contract_subject with zero timestamp, illegal budget overrides, and valid params; invoke driver advance_confirmation and advance_subject_clock on valid and failing inputs.
/// Assert: factory refusals match whole expected SubmissionError; valid prepared subject drives confirmation and clock accurately and downcasts ConfirmationControlRejected and ClockArithmeticOverflow opaque member errors on failure.
#[test]
fn factory_preparation_and_driver_confirmation_and_clock_controls() -> Result<(), String> {
    // Arrange
    let sf_factory = build_submission_substitute_subject_factory(Default::default());
    let sp_factory = build_submission_substitute_subject_factory(
        SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(build_sponsored_declaration(
                SubmissionIdentifier::Paymaster,
                SubmissionFinalityMode::Terminal,
            )),
            ..Default::default()
        },
    );

    // Act
    let zero_ts_err = sf_factory
        .prepare_port_contract_subject(
            PrepareSubmissionContractSubjectParams {
                initial_unix_millis: 0,
                confirmation_mode: SubmissionConfirmationMode::ImmediateAtRequestedTier,
                initial_sponsor_budget_units: None,
            },
            PrepareSubmissionContractSubjectPayload,
        )
        .err()
        .ok_or_else(|| "expected zero timestamp error".to_owned())?;
    let sf_budget_err = sf_factory
        .prepare_port_contract_subject(
            PrepareSubmissionContractSubjectParams {
                initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
                confirmation_mode: SubmissionConfirmationMode::ImmediateAtRequestedTier,
                initial_sponsor_budget_units: Some(10),
            },
            PrepareSubmissionContractSubjectPayload,
        )
        .err()
        .ok_or_else(|| "expected self-funded budget error".to_owned())?;
    let sp_budget_err = sp_factory
        .prepare_port_contract_subject(
            PrepareSubmissionContractSubjectParams {
                initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
                confirmation_mode: SubmissionConfirmationMode::ImmediateAtRequestedTier,
                initial_sponsor_budget_units: Some(MAX_SPONSOR_UNITS.saturating_add(1)),
            },
            PrepareSubmissionContractSubjectPayload,
        )
        .err()
        .ok_or_else(|| "expected sponsored budget error".to_owned())?;
    let prepared = sf_factory
        .prepare_port_contract_subject(
            PrepareSubmissionContractSubjectParams {
                initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
                confirmation_mode: SubmissionConfirmationMode::PendingUntilAdvanced,
                initial_sponsor_budget_units: None,
            },
            PrepareSubmissionContractSubjectPayload,
        )
        .map_err(|e| e.to_string())?;

    let (intent, dedup) = build_base_intent_and_dedup(IntentActionKind::Grant, 7, 0x77, vec![7])?;
    let (_unknown_intent, unknown_dedup) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 8, 0x78, vec![8])?;
    let plan = build_submission_plan_parameters(Default::default());
    let _ = block_on_test(prepared.port.invoke(
        SubmissionPortParams { plan_params: plan },
        build_fresh_payload(intent, build_valid_tls_profile(), None, None),
    ))
    .map_err(|e| e.to_string())?;

    let conf_ok = block_on_test(prepared.driver.advance_confirmation(
        AdvancePortContractConfirmationParams {
            target_tier: SettlementTierIdentifier::Soft,
        },
        AdvancePortContractConfirmationPayload {
            deduplication_key: dedup,
        },
    ))
    .map_err(|e| e.to_string())?;
    let conf_err = block_on_test(prepared.driver.advance_confirmation(
        AdvancePortContractConfirmationParams {
            target_tier: SettlementTierIdentifier::Hard,
        },
        AdvancePortContractConfirmationPayload {
            deduplication_key: unknown_dedup,
        },
    ))
    .err()
    .ok_or_else(|| "expected confirmation driver error".to_owned())?;
    let clock_ok = block_on_test(prepared.driver.advance_subject_clock(
        AdvancePortContractClockParams {
            delta_millis: 1_000,
        },
        AdvancePortContractClockPayload,
    ))
    .map_err(|e| e.to_string())?;
    let clock_err = block_on_test(prepared.driver.advance_subject_clock(
        AdvancePortContractClockParams {
            delta_millis: u64::MAX,
        },
        AdvancePortContractClockPayload,
    ))
    .err()
    .ok_or_else(|| "expected clock overflow driver error".to_owned())?;

    // Assert
    assert_eq!(
        zero_ts_err,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                },
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        sf_budget_err,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                },
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        sp_budget_err,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::Paymaster),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                },
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(conf_ok, SettlementTierIdentifier::Soft);
    assert_eq!(
        conf_err,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(
                SubmissionSubstituteMemberError::ConfirmationControlRejected {
                    target_tier: SettlementTierIdentifier::Hard,
                }
            ),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        conf_err.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(
            &SubmissionSubstituteMemberError::ConfirmationControlRejected {
                target_tier: SettlementTierIdentifier::Hard,
            }
        )
    );
    assert_eq!(clock_ok, TEST_INITIAL_UNIX_MILLIS.saturating_add(1_000));
    assert_eq!(
        clock_err,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::ClockArithmeticOverflow {
                current_unix_millis: TEST_INITIAL_UNIX_MILLIS.saturating_add(1_000),
                delta_millis: u64::MAX,
            }),
            outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        clock_err.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(&SubmissionSubstituteMemberError::ClockArithmeticOverflow {
            current_unix_millis: TEST_INITIAL_UNIX_MILLIS.saturating_add(1_000),
            delta_millis: u64::MAX,
        })
    );
    Ok(())
} // factory_preparation_and_driver_confirmation_and_clock_controls
