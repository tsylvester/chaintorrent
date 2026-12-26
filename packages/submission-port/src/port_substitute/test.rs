//! Unit tests covering closed-set canonical ordering, spellings/Display, `try_from_name`/`TryFrom<&str>`, secret-free `Debug`/`Display`, and error `source()` delegation for [`super`].

#[path = "test_factory_and_driver.rs"]
mod factory_and_driver;
#[path = "test_fixtures.rs"]
mod fixtures;
#[path = "test_invoke_core.rs"]
mod invoke_core;
#[path = "test_invoke_pre_effect.rs"]
mod invoke_pre_effect;
#[path = "test_invoke_provisional_and_query.rs"]
mod invoke_provisional_and_query;
#[path = "test_invoke_sponsorship_and_provisional.rs"]
mod invoke_sponsorship;
#[path = "test_mock_and_builders.rs"]
mod mock_and_builders;
#[path = "test_port_contract.rs"]
mod port_contract;
#[path = "test_setup_and_control.rs"]
mod setup_and_control;

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentNonce, build_intent_nonce,
};

use crate::call::SubmissionContractError;
use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionOperationKind,
    SubmissionSettlementStatus,
};
use crate::error::{SubmissionDisposition, SubmissionErrorOverrides, build_submission_error};
use crate::reconcile::SubmissionReconcileError;

use super::{
    SubmissionConfirmationMode, SubmissionPortContractCheck, SubmissionPortContractViolation,
    SubmissionSubstituteControlError, SubmissionSubstituteDomain, SubmissionSubstituteMemberError,
    SubmissionSubstituteSetupError, SubmissionSubstituteState,
    build_prepared_submission_port_contract_subject, build_submission_port_contract_runner_deps,
    build_submission_port_substitute, build_submission_substitute_subject_factory,
};

/// Covers: LC-13@v2, LC07@v2, RO-01@v2, RO-02@v2, XA-03@v2, XA-11@v2, X33@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on SubmissionSubstituteDomain, SubmissionSubstituteState, SubmissionConfirmationMode, and SubmissionPortContractCheck matches derived Ord and BTreeSet iteration in strictly ascending order.
/// Arrange: reversed slices of all four closed identifier sets.
/// Act: check adjacent Ord comparisons and insert each reversed set into a BTreeSet.
/// Assert: every ALL slice is strictly ascending and equals its BTreeSet iteration order with expected lengths.
#[test]
fn closed_set_identifiers_order_matches_all_and_btreeset() {
    // Arrange
    let domains_rev: Vec<SubmissionSubstituteDomain> = SubmissionSubstituteDomain::ALL
        .iter()
        .copied()
        .rev()
        .collect();
    let states_rev: Vec<SubmissionSubstituteState> = SubmissionSubstituteState::ALL
        .iter()
        .copied()
        .rev()
        .collect();
    let modes_rev: Vec<SubmissionConfirmationMode> = SubmissionConfirmationMode::ALL
        .iter()
        .copied()
        .rev()
        .collect();
    let checks_rev: Vec<SubmissionPortContractCheck> = SubmissionPortContractCheck::ALL
        .iter()
        .copied()
        .rev()
        .collect();

    // Act
    let domains_set: Vec<_> = domains_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let states_set: Vec<_> = states_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let modes_set: Vec<_> = modes_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let checks_set: Vec<_> = checks_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(SubmissionSubstituteDomain::ALL.len(), 4);
    assert_eq!(SubmissionSubstituteState::ALL.len(), 7);
    assert_eq!(SubmissionConfirmationMode::ALL.len(), 2);
    assert_eq!(SubmissionPortContractCheck::ALL.len(), 8);
    assert!(
        SubmissionSubstituteDomain::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        SubmissionSubstituteState::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        SubmissionConfirmationMode::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        SubmissionPortContractCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(
        domains_set.as_slice(),
        SubmissionSubstituteDomain::ALL.as_slice()
    );
    assert_eq!(
        states_set.as_slice(),
        SubmissionSubstituteState::ALL.as_slice()
    );
    assert_eq!(
        modes_set.as_slice(),
        SubmissionConfirmationMode::ALL.as_slice()
    );
    assert_eq!(
        checks_set.as_slice(),
        SubmissionPortContractCheck::ALL.as_slice()
    );
} // closed_set_identifiers_order_matches_all_and_btreeset

/// Covers: LC-13@v2, LC07@v2, RO-01@v2, RO-02@v2, XA-03@v2, XA-11@v2, X33@v2, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-FROM-NAME-VALID, BRANCH-IDENTIFIER-FROM-NAME-UNKNOWN
/// Contract: every closed identifier exposes distinct lowercase snake-case name() and Display spellings, admits exact spellings via try_from_name and TryFrom<&str>, and refuses unknown/uppercase/padded/empty text under its matching SubmissionSubstituteDomain.
/// Arrange: all variants across the four closed identifier enums plus invalid inputs ("", "HEALTHY", " healthy ", "unknown_value").
/// Act: compare name() and Display::fmt, round-trip every variant through try_from_name and TryFrom<&str>, and test invalid inputs on every domain.
/// Assert: all names are unique and match Display, valid spellings round-trip identically, and invalid spellings fail with UnknownIdentifierName carrying the exact domain and unrecognized text.
#[test]
fn closed_set_identifiers_spelling_display_and_boundary_admission() {
    // Arrange
    let invalid_inputs = ["", "HEALTHY", " healthy ", "unknown_value"];

    // Act
    let domain_checks: Vec<_> = SubmissionSubstituteDomain::ALL
        .iter()
        .map(|&variant| {
            let name = variant.name();
            (
                variant,
                name,
                variant.to_string(),
                SubmissionSubstituteDomain::try_from_name(name),
                SubmissionSubstituteDomain::try_from(name),
            )
        })
        .collect();
    let state_checks: Vec<_> = SubmissionSubstituteState::ALL
        .iter()
        .map(|&variant| {
            let name = variant.name();
            (
                variant,
                name,
                variant.to_string(),
                SubmissionSubstituteState::try_from_name(name),
                SubmissionSubstituteState::try_from(name),
            )
        })
        .collect();
    let mode_checks: Vec<_> = SubmissionConfirmationMode::ALL
        .iter()
        .map(|&variant| {
            let name = variant.name();
            (
                variant,
                name,
                variant.to_string(),
                SubmissionConfirmationMode::try_from_name(name),
                SubmissionConfirmationMode::try_from(name),
            )
        })
        .collect();
    let check_checks: Vec<_> = SubmissionPortContractCheck::ALL
        .iter()
        .map(|&variant| {
            let name = variant.name();
            (
                variant,
                name,
                variant.to_string(),
                SubmissionPortContractCheck::try_from_name(name),
                SubmissionPortContractCheck::try_from(name),
            )
        })
        .collect();
    let invalid_results: Vec<_> = invalid_inputs
        .iter()
        .map(|&bad| {
            (
                bad,
                SubmissionSubstituteDomain::try_from_name(bad),
                SubmissionSubstituteState::try_from_name(bad),
                SubmissionConfirmationMode::try_from_name(bad),
                SubmissionPortContractCheck::try_from_name(bad),
            )
        })
        .collect();

    // Assert
    let mut domain_names = BTreeSet::new();
    for (variant, name, display, from_name, try_from) in domain_checks {
        assert_eq!(display, name);
        assert_eq!(from_name, Ok(variant));
        assert_eq!(try_from, Ok(variant));
        assert!(domain_names.insert(name));
    }
    let mut state_names = BTreeSet::new();
    for (variant, name, display, from_name, try_from) in state_checks {
        assert_eq!(display, name);
        assert_eq!(from_name, Ok(variant));
        assert_eq!(try_from, Ok(variant));
        assert!(state_names.insert(name));
    }
    let mut mode_names = BTreeSet::new();
    for (variant, name, display, from_name, try_from) in mode_checks {
        assert_eq!(display, name);
        assert_eq!(from_name, Ok(variant));
        assert_eq!(try_from, Ok(variant));
        assert!(mode_names.insert(name));
    }
    let mut check_names = BTreeSet::new();
    for (variant, name, display, from_name, try_from) in check_checks {
        assert_eq!(display, name);
        assert_eq!(from_name, Ok(variant));
        assert_eq!(try_from, Ok(variant));
        assert!(check_names.insert(name));
    }
    for (bad, domain_err, state_err, mode_err, check_err) in invalid_results {
        assert_eq!(
            domain_err,
            Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: SubmissionSubstituteDomain::Domain,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            state_err,
            Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: SubmissionSubstituteDomain::ServiceState,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            mode_err,
            Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: SubmissionSubstituteDomain::ConfirmationMode,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            check_err,
            Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: SubmissionSubstituteDomain::ContractCheck,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
} // closed_set_identifiers_spelling_display_and_boundary_admission

/// Covers: LC-13@v2, RO-01@v2, RO-02@v2, XA-03@v2, X33@v2, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATION
/// Contract: substitute, harness, and error types render secret-free metadata-only Debug/Display text without raw secret or signature bytes, and Error::source returns Some solely on the seven callee-delegation variants of SubmissionPortContractViolation.
/// Arrange: SubmissionPortSubstitute, PreparedSubmissionPortContractSubject, SubmissionPortContractRunnerDeps, and representative variants of SetupError, ControlError, MemberError, and ContractViolation (both local and callee-delegation).
/// Act: format each value via Debug/Display and query std::error::Error::source across every error variant.
/// Assert: Debug/Display output contains canonical identifiers and omits raw secret/signature bytes; local errors return source() == None while the seven delegation variants return source().is_some().
#[test]
fn debug_display_secret_free_and_error_source_delegation() {
    // Arrange
    let substitute = build_submission_port_substitute(Default::default());
    let factory = build_submission_substitute_subject_factory(Default::default());
    let subject = build_prepared_submission_port_contract_subject(
        Arc::new(substitute.clone()),
        Arc::new(substitute.clone()),
        Default::default(),
    );
    let deps = build_submission_port_contract_runner_deps(Arc::new(factory), Default::default());
    let intent_nonce: IntentNonce = build_intent_nonce(Default::default());

    let setup_errors = [
        SubmissionSubstituteSetupError::UnknownIdentifierName {
            domain: SubmissionSubstituteDomain::ServiceState,
            unrecognized_name: "bad".to_owned(),
        },
        SubmissionSubstituteSetupError::ZeroInitialTimestamp,
        SubmissionSubstituteSetupError::SelfFundedForbidsSponsorBudget { actual_units: 5 },
        SubmissionSubstituteSetupError::SponsorBudgetExceedsMaximum {
            actual_units: 99,
            max_units: 10,
        },
        SubmissionSubstituteSetupError::SponsorCostOutOfBounds {
            funding_mode: SubmissionFundingMode::Sponsored,
            actual_units: 0,
            min_units: 1,
            max_units: 10,
        },
    ];
    let control_errors = [
        SubmissionSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 1,
        },
        SubmissionSubstituteControlError::UnknownSubmissionKey,
        SubmissionSubstituteControlError::ConfirmationTierNotSupported {
            tier: SettlementTierIdentifier::Settled,
        },
        SubmissionSubstituteControlError::ConfirmationTierRegression {
            current_tier: SettlementTierIdentifier::Hard,
            requested_tier: SettlementTierIdentifier::Soft,
        },
        SubmissionSubstituteControlError::RecordAlreadyObservedRefusal,
        SubmissionSubstituteControlError::RecordAlreadyPositiveReceipt,
        SubmissionSubstituteControlError::ObservationPrecedesSubmission {
            submitted_at_unix_millis: 20,
            observed_at_unix_millis: 10,
        },
        SubmissionSubstituteControlError::SelfFundedForbidsSponsorBudget { actual_units: 1 },
        SubmissionSubstituteControlError::SponsorBudgetExceedsMaximum {
            actual_units: 20,
            max_units: 10,
        },
    ];
    let member_errors = [
        SubmissionSubstituteMemberError::TransportUnavailable {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
        SubmissionSubstituteMemberError::PolicyRejected {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
        SubmissionSubstituteMemberError::DeadlineElapsedBeforeBroadcast {
            operation_kind: SubmissionOperationKind::SubmitIntent,
            deadline_millis: 5_000,
        },
        SubmissionSubstituteMemberError::BroadcastOutcomeAmbiguous {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
        SubmissionSubstituteMemberError::OnChainExecutionReverted {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
        SubmissionSubstituteMemberError::IntentNonceReplayRefused {
            intent_nonce,
            same_deduplication_key: true,
        },
        SubmissionSubstituteMemberError::StaleIntentNonceRefused {
            presented_nonce: intent_nonce,
            highest_consumed_nonce: intent_nonce,
        },
        SubmissionSubstituteMemberError::ProvisionalTransitionConflict {
            existing_status: SubmissionSettlementStatus::Finalized,
            requested_operation: SubmissionOperationKind::CompensateProvisional,
        },
        SubmissionSubstituteMemberError::ClockArithmeticOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 5,
        },
        SubmissionSubstituteMemberError::ConfirmationControlRejected {
            target_tier: SettlementTierIdentifier::Settled,
        },
    ];
    let local_violations = [
        SubmissionPortContractViolation::InvalidCaseCount {
            actual_cases: 0,
            min_cases: 1,
            max_cases: 64,
        },
        SubmissionPortContractViolation::ZeroInitialTimestampConfigured,
        SubmissionPortContractViolation::MissingTargetChainId {
            namespace: Caip2ChainNamespace::Eip155,
        },
        SubmissionPortContractViolation::TargetChainNamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        },
        SubmissionPortContractViolation::ExpectedRefusalMissing {
            check: SubmissionPortContractCheck::ZeroRttRejectingTlsProfileEnforcement,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
        SubmissionPortContractViolation::RefusalDispositionMismatch {
            check: SubmissionPortContractCheck::NonzeroPaidSelfFundedIsolation,
            expected_disposition: SubmissionDisposition::ValueRefusal,
            actual_disposition: SubmissionDisposition::PreEffectFailure,
        },
        SubmissionPortContractViolation::SingleUseRecoveryMismatch {
            check: SubmissionPortContractCheck::SponsorshipBudgetAndQuotaExhaustion,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
        SubmissionPortContractViolation::StateInvariantMismatch {
            check: SubmissionPortContractCheck::StagedChainConfirmationAndReceiptQuery,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        },
    ];
    let delegating_violations = [
        SubmissionPortContractViolation::BaselineCallContract(Box::new(
            SubmissionContractError::InvalidCaseCount {
                actual_cases: 0,
                min_cases: 1,
                max_cases: 64,
            },
        )),
        SubmissionPortContractViolation::SubjectPreparation {
            check: SubmissionPortContractCheck::ProducerAndConsumerBaseline,
            source: Box::new(build_submission_error(SubmissionErrorOverrides {
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            })),
        },
        SubmissionPortContractViolation::DriverOperationFailed {
            check: SubmissionPortContractCheck::StagedChainConfirmationAndReceiptQuery,
            source: Box::new(build_submission_error(SubmissionErrorOverrides {
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            })),
        },
        SubmissionPortContractViolation::UnexpectedPortError {
            check: SubmissionPortContractCheck::ProvisionalCompensableLifecycle,
            operation_kind: SubmissionOperationKind::FinalizeProvisional,
            source: Box::new(build_submission_error(SubmissionErrorOverrides {
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            })),
        },
        SubmissionPortContractViolation::ReconciliationFailed {
            check: SubmissionPortContractCheck::LapsedLeaseStoreReconciliation,
            source: Box::new(SubmissionReconcileError::ZeroCallStartTimestamp),
        },
        SubmissionPortContractViolation::IdempotencyStoreFailed {
            check: SubmissionPortContractCheck::LapsedLeaseStoreReconciliation,
            source: Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )),
        },
        SubmissionPortContractViolation::DeclarationFailed {
            check: SubmissionPortContractCheck::ExplicitNonceReplayAndSignatureInvariance,
            source: Box::new(SubmissionDeclarationError::ZeroExpiryTimestamp),
        },
    ];

    // Act
    let sub_debug = format!("{substitute:?}");
    let subject_debug = format!("{subject:?}");
    let deps_debug = format!("{deps:?}");

    // Assert
    assert!(sub_debug.contains("SubmissionPortSubstitute"));
    assert!(sub_debug.contains("healthy"));
    assert!(subject_debug.contains("PreparedSubmissionPortContractSubject"));
    assert!(deps_debug.contains("SubmissionPortContractRunnerDeps"));
    for err in &setup_errors {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    for err in &control_errors {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    for err in &member_errors {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    for err in &local_violations {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    for err in &delegating_violations {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_some());
    }
} // debug_display_secret_free_and_error_source_delegation
