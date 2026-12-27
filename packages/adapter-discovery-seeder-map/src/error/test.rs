//! Unit tests covering closed-set ordering, identifier spellings, constructors, and
//! context/inner-cause accessors for [`super`].

use std::collections::BTreeSet;
use std::mem::size_of;

use chain_port::declaration::ChainOperation;
use chain_port::error::{
    ChainCauseInput, ChainDisposition, ChainErrorOverrides, SampleChainMemberError,
    SampleChainMemberErrorOverrides, build_chain_error, build_sample_chain_member_error,
};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};

use crate::declaration::{SEEDER_MAP_DISCOVERY_IDENTIFIER, SEEDER_MAP_INNER_CHAIN_OPERATION};

use super::{
    CallDeadlineExpiredParamsOverrides, DeploymentLocatorQueryRefusalParamsOverrides,
    InnerChainErrorParamsOverrides, InnerClockErrorParamsOverrides,
    MalformedLocatorHintParamsOverrides, SeederMapDiscoveryError, SeederMapDiscoveryErrorKind,
    SeederMapDiscoveryRecoveryAction, SeederMapLocatorHintRejectReason,
    SettlementTierFloorRefusalParamsOverrides, build_call_deadline_expired_params,
    build_deployment_locator_query_refusal_params, build_inner_chain_error_params,
    build_inner_clock_error_params, build_malformed_locator_hint_params,
    build_settlement_tier_floor_refusal_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-02@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders SeederMapDiscoveryErrorKind::ALL, SeederMapDiscoveryRecoveryAction::ALL, and SeederMapLocatorHintRejectReason::ALL in strictly ascending declaration order matching BTreeSet iteration.
/// Arrange: ALL slices for all three closed-set identifier enums in declaration and reversed orders.
/// Act: check pairwise ascending Ord inequalities and collect reversed ALL slices into BTreeSets.
/// Assert: every ALL slice is strictly ascending under Ord and collecting reversed ALL into BTreeSet reproduces ALL identically.
#[test]
fn closed_set_identifiers_order_strictly_ascending_matching_all_and_btreeset() {
    // Arrange
    let kinds = SeederMapDiscoveryErrorKind::ALL;
    let actions = SeederMapDiscoveryRecoveryAction::ALL;
    let reasons = SeederMapLocatorHintRejectReason::ALL;

    // Act
    let kinds_ascending = kinds.windows(2).all(|pair| pair[0] < pair[1]);
    let actions_ascending = actions.windows(2).all(|pair| pair[0] < pair[1]);
    let reasons_ascending = reasons.windows(2).all(|pair| pair[0] < pair[1]);
    let kind_set: Vec<_> = kinds
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let action_set: Vec<_> = actions
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reason_set: Vec<_> = reasons
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(kinds_ascending);
    assert!(actions_ascending);
    assert!(reasons_ascending);
    assert_eq!(kind_set.as_slice(), kinds.as_slice());
    assert_eq!(action_set.as_slice(), actions.as_slice());
    assert_eq!(reason_set.as_slice(), reasons.as_slice());
} // closed_set_identifiers_order_strictly_ascending_matching_all_and_btreeset

/// Covers: SW-02@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING
/// Contract: every closed variant of SeederMapDiscoveryErrorKind, SeederMapDiscoveryRecoveryAction, and SeederMapLocatorHintRejectReason maps to its distinct canonical lowercase snake-case name() and Display writes name() verbatim.
/// Arrange: expected (variant, canonical_name) tables for all three identifier enums.
/// Act: evaluate name() and format!("{variant}") across every variant and collect unique spellings.
/// Assert: every variant's name() and Display output equal the exact canonical spelling with zero duplicate spellings per enum.
#[test]
fn closed_set_identifiers_render_distinct_canonical_names_and_display() {
    // Arrange
    let expected_kinds = [
        (
            SeederMapDiscoveryErrorKind::DeploymentLocatorQuery,
            "deployment_locator_query",
        ),
        (
            SeederMapDiscoveryErrorKind::SettlementTierFloor,
            "settlement_tier_floor",
        ),
        (
            SeederMapDiscoveryErrorKind::MalformedLocatorHint,
            "malformed_locator_hint",
        ),
        (
            SeederMapDiscoveryErrorKind::CallDeadlineExpired,
            "call_deadline_expired",
        ),
        (SeederMapDiscoveryErrorKind::InnerChain, "inner_chain"),
        (SeederMapDiscoveryErrorKind::InnerClock, "inner_clock"),
    ];
    let expected_actions = [
        (
            SeederMapDiscoveryRecoveryAction::InspectQueryAndDeclaration,
            "inspect_query_and_declaration",
        ),
        (
            SeederMapDiscoveryRecoveryAction::AwaitMinimumSettlementTier,
            "await_minimum_settlement_tier",
        ),
        (
            SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget,
            "retry_within_deadline_budget",
        ),
        (
            SeederMapDiscoveryRecoveryAction::FollowChainQuorumGuidance,
            "follow_chain_quorum_guidance",
        ),
        (
            SeederMapDiscoveryRecoveryAction::InspectClockAuthorityScope,
            "inspect_clock_authority_scope",
        ),
    ];
    let expected_reasons = [
        (
            SeederMapLocatorHintRejectReason::NonDeploymentScopedLocator,
            "non_deployment_scoped_locator",
        ),
        (
            SeederMapLocatorHintRejectReason::UnsupportedEndpointKind,
            "unsupported_endpoint_kind",
        ),
        (
            SeederMapLocatorHintRejectReason::InvalidLocatorEncoding,
            "invalid_locator_encoding",
        ),
        (
            SeederMapLocatorHintRejectReason::ExceedsCandidateLimit,
            "exceeds_candidate_limit",
        ),
    ];

    // Act
    let kind_names: BTreeSet<&str> = SeederMapDiscoveryErrorKind::ALL
        .into_iter()
        .map(SeederMapDiscoveryErrorKind::name)
        .collect();
    let action_names: BTreeSet<&str> = SeederMapDiscoveryRecoveryAction::ALL
        .into_iter()
        .map(SeederMapDiscoveryRecoveryAction::name)
        .collect();
    let reason_names: BTreeSet<&str> = SeederMapLocatorHintRejectReason::ALL
        .into_iter()
        .map(SeederMapLocatorHintRejectReason::name)
        .collect();

    // Assert
    assert_eq!(kind_names.len(), SeederMapDiscoveryErrorKind::ALL.len());
    assert_eq!(
        action_names.len(),
        SeederMapDiscoveryRecoveryAction::ALL.len()
    );
    assert_eq!(
        reason_names.len(),
        SeederMapLocatorHintRejectReason::ALL.len()
    );
    for (variant, expected) in expected_kinds {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
    }
    for (variant, expected) in expected_actions {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
    }
    for (variant, expected) in expected_reasons {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
    }
} // closed_set_identifiers_render_distinct_canonical_names_and_display

/// Covers: SW-02@v2, BRANCH-CONSTRUCT-DEPLOYMENT-LOCATOR-QUERY-REFUSAL, BRANCH-CONSTRUCT-SETTLEMENT-TIER-FLOOR-REFUSAL, BRANCH-CONSTRUCT-MALFORMED-LOCATOR-HINT, BRANCH-CONSTRUCT-CALL-DEADLINE-EXPIRED, BRANCH-INSPECT-CONTEXT-AND-INNER-CAUSE-PRESENT, BRANCH-INSPECT-CONTEXT-AND-INNER-CAUSE-ABSENT
/// Contract: local constructors produce pointer-sized Send+Sync+'static SeederMapDiscoveryError values whose present accessors return exact context values and absent accessors return None.
/// Arrange: typed parameter structs for DeploymentLocatorQuery, SettlementTierFloor, MalformedLocatorHint, and CallDeadlineExpired via test-support builders.
/// Act: construct all four local SeederMapDiscoveryError variants and inspect size, thread-safety, member, kind, and all six context/inner-cause accessors.
/// Assert: size equals usize (<= 128 bytes), member equals SEEDER_MAP_DISCOVERY_IDENTIFIER, kind and present fields match inputs, and absent fields return None.
#[test]
fn local_constructors_expose_exact_present_and_absent_fields_within_pointer_size() {
    // Arrange
    assert_send_sync_static::<SeederMapDiscoveryError>();
    let query_params = build_deployment_locator_query_refusal_params(
        DeploymentLocatorQueryRefusalParamsOverrides {
            chain_operation: Some(ChainOperation::ReadDeploymentAndLocators),
        },
    );
    let tier_params =
        build_settlement_tier_floor_refusal_params(SettlementTierFloorRefusalParamsOverrides {
            chain_operation: Some(ChainOperation::CurrentSettlementReference),
        });
    let hint_params = build_malformed_locator_hint_params(MalformedLocatorHintParamsOverrides {
        reason: Some(SeederMapLocatorHintRejectReason::UnsupportedEndpointKind),
    });
    let deadline_params = build_call_deadline_expired_params(CallDeadlineExpiredParamsOverrides {
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        deadline_millis: Some(2_500_u64),
    });

    // Act
    let query_err = SeederMapDiscoveryError::deployment_locator_query_refusal(query_params);
    let tier_err = SeederMapDiscoveryError::settlement_tier_floor_refusal(tier_params);
    let hint_err = SeederMapDiscoveryError::malformed_locator_hint(hint_params);
    let deadline_err = SeederMapDiscoveryError::call_deadline_expired(deadline_params);

    // Assert
    assert_eq!(size_of::<SeederMapDiscoveryError>(), size_of::<usize>());
    assert!(size_of::<SeederMapDiscoveryError>() <= 128);

    assert_eq!(query_err.member(), SEEDER_MAP_DISCOVERY_IDENTIFIER);
    assert_eq!(
        query_err.kind(),
        SeederMapDiscoveryErrorKind::DeploymentLocatorQuery
    );
    assert_eq!(
        query_err.chain_operation(),
        Some(ChainOperation::ReadDeploymentAndLocators)
    );
    assert_eq!(query_err.clock_operation(), None);
    assert_eq!(query_err.locator_hint_reject_reason(), None);
    assert_eq!(query_err.deadline_millis(), None);
    assert_eq!(query_err.chain_error(), None);
    assert_eq!(query_err.clock_error(), None);

    assert_eq!(tier_err.member(), SEEDER_MAP_DISCOVERY_IDENTIFIER);
    assert_eq!(
        tier_err.kind(),
        SeederMapDiscoveryErrorKind::SettlementTierFloor
    );
    assert_eq!(
        tier_err.chain_operation(),
        Some(ChainOperation::CurrentSettlementReference)
    );
    assert_eq!(tier_err.clock_operation(), None);
    assert_eq!(tier_err.locator_hint_reject_reason(), None);
    assert_eq!(tier_err.deadline_millis(), None);
    assert_eq!(tier_err.chain_error(), None);
    assert_eq!(tier_err.clock_error(), None);

    assert_eq!(hint_err.member(), SEEDER_MAP_DISCOVERY_IDENTIFIER);
    assert_eq!(
        hint_err.kind(),
        SeederMapDiscoveryErrorKind::MalformedLocatorHint
    );
    assert_eq!(hint_err.chain_operation(), None);
    assert_eq!(hint_err.clock_operation(), None);
    assert_eq!(
        hint_err.locator_hint_reject_reason(),
        Some(SeederMapLocatorHintRejectReason::UnsupportedEndpointKind)
    );
    assert_eq!(hint_err.deadline_millis(), None);
    assert_eq!(hint_err.chain_error(), None);
    assert_eq!(hint_err.clock_error(), None);

    assert_eq!(deadline_err.member(), SEEDER_MAP_DISCOVERY_IDENTIFIER);
    assert_eq!(
        deadline_err.kind(),
        SeederMapDiscoveryErrorKind::CallDeadlineExpired
    );
    assert_eq!(deadline_err.chain_operation(), None);
    assert_eq!(
        deadline_err.clock_operation(),
        Some(ClockOperationKind::RetryBackoffWait)
    );
    assert_eq!(deadline_err.locator_hint_reject_reason(), None);
    assert_eq!(deadline_err.deadline_millis(), Some(2_500_u64));
    assert_eq!(deadline_err.chain_error(), None);
    assert_eq!(deadline_err.clock_error(), None);
} // local_constructors_expose_exact_present_and_absent_fields_within_pointer_size

/// Covers: SW-02@v2, BRANCH-CONSTRUCT-FROM-CHAIN-ERROR, BRANCH-CONSTRUCT-FROM-CLOCK-ERROR, BRANCH-INSPECT-CONTEXT-AND-INNER-CAUSE-PRESENT, BRANCH-INSPECT-CONTEXT-AND-INNER-CAUSE-ABSENT
/// Contract: from_chain_error and from_clock_error preserve inner ChainError and ClockError causes unchanged for typed borrowing and opaque member-source downcasting while returning None for unrelated context accessors.
/// Arrange: InnerChainErrorParams carrying a PreEffectFailure ChainError with SampleChainMemberError(code=77) and InnerClockErrorParams carrying a PreEffectFailure ClockError with SyntheticClockMemberError(code=404).
/// Act: construct both errors via from_chain_error and from_clock_error and inspect all accessors and inner member-source downcasts.
/// Assert: kind, operation, whole borrowed inner errors, and downcasted concrete sample errors match inputs verbatim while absent accessors return None.
#[test]
fn inner_family_constructors_preserve_chain_and_clock_errors_unchanged() {
    // Arrange
    let expected_chain_member = build_sample_chain_member_error(SampleChainMemberErrorOverrides {
        operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        code: Some(77_u16),
        ..Default::default()
    });
    let expected_inner_chain = build_chain_error(ChainErrorOverrides {
        disposition: Some(ChainDisposition::PreEffectFailure),
        operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        cause: Some(ChainCauseInput::MemberSource(Box::new(
            expected_chain_member,
        ))),
        ..Default::default()
    });
    let chain_params = build_inner_chain_error_params(InnerChainErrorParamsOverrides {
        chain_operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        source: Some(Box::new(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::PreEffectFailure),
            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                expected_chain_member,
            ))),
            ..Default::default()
        }))),
    });
    let expected_clock_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::WallClockSample),
            diagnostic_code: Some(404_u32),
        });
    let expected_inner_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(expected_clock_member)),
    });
    let clock_params = build_inner_clock_error_params(InnerClockErrorParamsOverrides {
        clock_operation: Some(ClockOperationKind::WallClockSample),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(expected_clock_member)),
        })),
    });

    // Act
    let chain_err = SeederMapDiscoveryError::from_chain_error(chain_params);
    let clock_err = SeederMapDiscoveryError::from_clock_error(clock_params);

    // Assert
    assert_eq!(chain_err.member(), SEEDER_MAP_DISCOVERY_IDENTIFIER);
    assert_eq!(chain_err.kind(), SeederMapDiscoveryErrorKind::InnerChain);
    assert_eq!(
        chain_err.chain_operation(),
        Some(SEEDER_MAP_INNER_CHAIN_OPERATION)
    );
    assert_eq!(chain_err.clock_operation(), None);
    assert_eq!(chain_err.locator_hint_reject_reason(), None);
    assert_eq!(chain_err.deadline_millis(), None);
    assert_eq!(chain_err.clock_error(), None);
    let inner_chain = chain_err
        .chain_error()
        .expect("InnerChain must borrow inner ChainError");
    assert_eq!(inner_chain, &expected_inner_chain);
    assert_eq!(
        inner_chain.downcast_member_source_ref::<SampleChainMemberError>(),
        Some(&expected_chain_member)
    );

    assert_eq!(clock_err.member(), SEEDER_MAP_DISCOVERY_IDENTIFIER);
    assert_eq!(clock_err.kind(), SeederMapDiscoveryErrorKind::InnerClock);
    assert_eq!(clock_err.chain_operation(), None);
    assert_eq!(
        clock_err.clock_operation(),
        Some(ClockOperationKind::WallClockSample)
    );
    assert_eq!(clock_err.locator_hint_reject_reason(), None);
    assert_eq!(clock_err.deadline_millis(), None);
    assert_eq!(clock_err.chain_error(), None);
    let inner_clock = clock_err
        .clock_error()
        .expect("InnerClock must borrow inner ClockError");
    assert_eq!(inner_clock, &expected_inner_clock);
    assert_eq!(
        inner_clock.downcast_member_source::<SyntheticClockMemberError>(),
        Some(&expected_clock_member)
    );
} // inner_family_constructors_preserve_chain_and_clock_errors_unchanged
