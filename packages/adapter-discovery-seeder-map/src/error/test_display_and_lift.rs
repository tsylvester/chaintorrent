//! Unit tests covering `into_discovery_error` family lifting, structural/outer `PartialEq`,
//! secret-free canonical `Display`, and `std::error::Error::source` chaining for [`super`].

use std::error::Error;

use chain_port::declaration::ChainOperation;
use chain_port::error::{
    ChainCauseInput, ChainDisposition, ChainError, ChainErrorOverrides, SampleChainMemberError,
    SampleChainMemberErrorOverrides, build_chain_error, build_sample_chain_member_error,
};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::{DiscoveryDisposition, DiscoveryErrorOverrides, build_discovery_error};

use crate::declaration::SEEDER_MAP_INNER_CHAIN_OPERATION;

use super::{
    SeederMapDiscoveryError, SeederMapDiscoveryErrorKind, SeederMapDiscoveryErrorOverrides,
    SeederMapDiscoveryRecoveryAction, SeederMapLocatorHintRejectReason,
    build_seeder_map_discovery_error,
};

/// Covers: SW-02@v2, BRANCH-INTO-DISCOVERY-ERROR
/// Contract: into_discovery_error lifts SeederMapDiscoveryError into DiscoveryError attributed to DiscoveryIdentifier::SeederMap with matching disposition, downcastable to &SeederMapDiscoveryError, and preserving Error::source() chains to inner ChainError and ClockError unchanged.
/// Arrange: an InnerChain SeederMapDiscoveryError carrying SampleChainMemberError(code=91), an InnerClock SeederMapDiscoveryError carrying SyntheticClockMemberError(code=509), and a local MalformedLocatorHint error, plus expected whole outer DiscoveryError, SeederMapDiscoveryError, and inner ChainError/ClockError values.
/// Act: lift each error via into_discovery_error(), downcast via downcast_member_source::<SeederMapDiscoveryError>(), and traverse std::error::Error::source().
/// Assert: each lifted DiscoveryError equals its expected whole outer DiscoveryError, downcasts to its exact whole SeederMapDiscoveryError, and exposes intact Error::source() chains reaching whole expected inner ChainError/ClockError and their concrete member sources.
#[test]
fn into_discovery_error_preserves_attribution_disposition_and_nested_source_chain() {
    // Arrange
    let expected_chain_member = build_sample_chain_member_error(SampleChainMemberErrorOverrides {
        operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        code: Some(91_u16),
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
    let chain_wrapped = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
        chain_operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        chain_error: Some(Box::new(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::PreEffectFailure),
            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                expected_chain_member,
            ))),
            ..Default::default()
        }))),
        ..Default::default()
    });
    let expected_chain_outer = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
        chain_operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        chain_error: Some(Box::new(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::PreEffectFailure),
            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                expected_chain_member,
            ))),
            ..Default::default()
        }))),
        ..Default::default()
    });
    let expected_lifted_chain = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        ..Default::default()
    });

    let expected_clock_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            diagnostic_code: Some(509_u32),
        });
    let expected_inner_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(expected_clock_member)),
    });
    let clock_wrapped = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(expected_clock_member)),
        })),
        ..Default::default()
    });
    let expected_clock_outer = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(expected_clock_member)),
        })),
        ..Default::default()
    });
    let expected_lifted_clock = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        ..Default::default()
    });

    let local_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::MalformedLocatorHint),
        reason: Some(SeederMapLocatorHintRejectReason::ExceedsCandidateLimit),
        ..Default::default()
    });
    let expected_local = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::MalformedLocatorHint),
        reason: Some(SeederMapLocatorHintRejectReason::ExceedsCandidateLimit),
        ..Default::default()
    });
    let expected_lifted_local = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(DiscoveryIdentifier::SeederMap),
        ..Default::default()
    });

    // Act
    let lifted_chain = chain_wrapped.into_discovery_error();
    let lifted_clock = clock_wrapped.into_discovery_error();
    let lifted_local = local_err.into_discovery_error();

    // Assert
    assert_eq!(lifted_chain, expected_lifted_chain);
    let recovered_chain_member_err = lifted_chain
        .downcast_member_source::<SeederMapDiscoveryError>()
        .expect("DiscoveryError must downcast to SeederMapDiscoveryError");
    assert_eq!(recovered_chain_member_err, &expected_chain_outer);
    let inner_chain = lifted_chain
        .source()
        .and_then(Error::source)
        .and_then(|err| err.downcast_ref::<ChainError>())
        .expect("DiscoveryError::source chain must reach inner ChainError");
    assert_eq!(inner_chain, &expected_inner_chain);
    assert_eq!(
        inner_chain.downcast_member_source_ref::<SampleChainMemberError>(),
        Some(&expected_chain_member)
    );

    assert_eq!(lifted_clock, expected_lifted_clock);
    let recovered_clock_member_err = lifted_clock
        .downcast_member_source::<SeederMapDiscoveryError>()
        .expect("DiscoveryError must downcast to SeederMapDiscoveryError");
    assert_eq!(recovered_clock_member_err, &expected_clock_outer);
    let inner_clock = lifted_clock
        .source()
        .and_then(Error::source)
        .and_then(|err| err.downcast_ref::<ClockError>())
        .expect("DiscoveryError::source chain must reach inner ClockError");
    assert_eq!(inner_clock, &expected_inner_clock);
    assert_eq!(
        inner_clock.downcast_member_source::<SyntheticClockMemberError>(),
        Some(&expected_clock_member)
    );

    assert_eq!(lifted_local, expected_lifted_local);
    assert_eq!(
        lifted_local.downcast_member_source::<SeederMapDiscoveryError>(),
        Some(&expected_local)
    );
    assert!(lifted_local.source().and_then(Error::source).is_none());
} // into_discovery_error_preserves_attribution_disposition_and_nested_source_chain

/// Covers: SW-02@v2, BRANCH-ERROR-EQUALITY
/// Contract: PartialEq compares SeederMapDiscoveryError structurally across variants and context fields while delegating InnerChain and InnerClock equality to ChainError::eq and ClockError::eq up to opaque inner member-source boundaries.
/// Arrange: equal and unequal local variant pairs plus InnerChain and InnerClock pairs differing only in opaque inner member-source codes vs differing in context operation or disposition.
/// Act: evaluate == and != across all pairs.
/// Assert: matching variants/fields and outer-equal inner errors compare equal while differing variants, operations, deadlines, reasons, or inner dispositions compare unequal.
#[test]
fn partial_eq_compares_structure_and_inherits_inner_outer_equality() {
    // Arrange
    let local_a = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::CallDeadlineExpired),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        deadline_millis: Some(1_000_u64),
        ..Default::default()
    });
    let local_b = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::CallDeadlineExpired),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        deadline_millis: Some(1_000_u64),
        ..Default::default()
    });
    let local_diff_deadline = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::CallDeadlineExpired),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        deadline_millis: Some(2_000_u64),
        ..Default::default()
    });
    let local_diff_variant = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::DeploymentLocatorQuery),
        ..Default::default()
    });

    let chain_code_1 = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
        chain_operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        chain_error: Some(Box::new(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::PreEffectFailure),
            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                    operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
                    code: Some(1_u16),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        }))),
        ..Default::default()
    });
    let chain_code_2 = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
        chain_operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        chain_error: Some(Box::new(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::PreEffectFailure),
            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                    operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
                    code: Some(2_u16),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        }))),
        ..Default::default()
    });
    let chain_diff_op = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
        chain_operation: Some(ChainOperation::CurrentSettlementReference),
        chain_error: Some(Box::new(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::PreEffectFailure),
            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                    operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
                    code: Some(1_u16),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        }))),
        ..Default::default()
    });

    let clock_code_1 = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(
                build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                    operation: Some(ClockOperationKind::RetryBackoffWait),
                    diagnostic_code: Some(100_u32),
                }),
            )),
        })),
        ..Default::default()
    });
    let clock_code_2 = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(
                build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                    operation: Some(ClockOperationKind::RetryBackoffWait),
                    diagnostic_code: Some(200_u32),
                }),
            )),
        })),
        ..Default::default()
    });
    let clock_diff_disp = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: None,
        })),
        ..Default::default()
    });

    // Act
    let local_eq = local_a == local_b;
    let local_ne_deadline = local_a != local_diff_deadline;
    let local_ne_variant = local_a != local_diff_variant;
    let chain_outer_eq = chain_code_1 == chain_code_2;
    let chain_ne_op = chain_code_1 != chain_diff_op;
    let clock_outer_eq = clock_code_1 == clock_code_2;
    let clock_ne_disp = clock_code_1 != clock_diff_disp;

    // Assert
    assert!(local_eq);
    assert!(local_ne_deadline);
    assert!(local_ne_variant);
    assert!(chain_outer_eq);
    assert!(chain_ne_op);
    assert!(clock_outer_eq);
    assert!(clock_ne_disp);
} // partial_eq_compares_structure_and_inherits_inner_outer_equality

/// Covers: XA-04@v4, BRANCH-ERROR-DISPLAY
/// Contract: Display renders secret-free canonical name() spellings for member, kind, disposition, recovery_action, variant context fields, and inner ChainError/ClockError Display text with zero Debug formatting.
/// Arrange: all six SeederMapDiscoveryError variants with explicit context identifiers and inner errors.
/// Act: format each variant via to_string().
/// Assert: each rendered string contains exact canonical name() spellings, deadline/inner Display text where present, and zero Rust Debug variant names.
#[test]
fn display_renders_canonical_spellings_and_inner_display_without_debug_tokens() {
    // Arrange
    let query_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::DeploymentLocatorQuery),
        chain_operation: Some(ChainOperation::ReadDeploymentAndLocators),
        ..Default::default()
    });
    let tier_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::SettlementTierFloor),
        chain_operation: Some(ChainOperation::CurrentSettlementReference),
        ..Default::default()
    });
    let hint_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::MalformedLocatorHint),
        reason: Some(SeederMapLocatorHintRejectReason::InvalidLocatorEncoding),
        ..Default::default()
    });
    let deadline_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::CallDeadlineExpired),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        deadline_millis: Some(4_200_u64),
        ..Default::default()
    });
    let inner_chain_raw = build_chain_error(ChainErrorOverrides {
        disposition: Some(ChainDisposition::PreEffectFailure),
        operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
        cause: Some(ChainCauseInput::MemberSource(Box::new(
            build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
                code: Some(33_u16),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let inner_chain_text = inner_chain_raw.to_string();
    let chain_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
        chain_operation: Some(ChainOperation::ReadDeploymentAndLocators),
        chain_error: Some(Box::new(inner_chain_raw)),
        ..Default::default()
    });
    let inner_clock_raw = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                operation: Some(ClockOperationKind::RetryBackoffWait),
                diagnostic_code: Some(88_u32),
            }),
        )),
    });
    let inner_clock_text = inner_clock_raw.to_string();
    let clock_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
        clock_operation: Some(ClockOperationKind::RetryBackoffWait),
        clock_error: Some(inner_clock_raw),
        ..Default::default()
    });

    // Act
    let query_text = query_err.to_string();
    let tier_text = tier_err.to_string();
    let hint_text = hint_err.to_string();
    let deadline_text = deadline_err.to_string();
    let chain_text = chain_err.to_string();
    let clock_text = clock_err.to_string();

    // Assert
    for rendered in [
        &query_text,
        &tier_text,
        &hint_text,
        &deadline_text,
        &chain_text,
        &clock_text,
    ] {
        assert!(rendered.contains(DiscoveryIdentifier::SeederMap.name()));
        assert!(!rendered.contains("DeploymentLocatorQuery"));
        assert!(!rendered.contains("SettlementTierFloor"));
        assert!(!rendered.contains("MalformedLocatorHint"));
        assert!(!rendered.contains("CallDeadlineExpired"));
        assert!(!rendered.contains("InnerChain"));
        assert!(!rendered.contains("InnerClock"));
    }

    assert!(query_text.contains(SeederMapDiscoveryErrorKind::DeploymentLocatorQuery.name()));
    assert!(query_text.contains(DiscoveryDisposition::ValueRefusal.name()));
    assert!(
        query_text.contains(SeederMapDiscoveryRecoveryAction::InspectQueryAndDeclaration.name())
    );
    assert!(query_text.contains(ChainOperation::ReadDeploymentAndLocators.name()));

    assert!(tier_text.contains(SeederMapDiscoveryErrorKind::SettlementTierFloor.name()));
    assert!(tier_text.contains(DiscoveryDisposition::ValueRefusal.name()));
    assert!(
        tier_text.contains(SeederMapDiscoveryRecoveryAction::AwaitMinimumSettlementTier.name())
    );
    assert!(tier_text.contains(ChainOperation::CurrentSettlementReference.name()));

    assert!(hint_text.contains(SeederMapDiscoveryErrorKind::MalformedLocatorHint.name()));
    assert!(hint_text.contains(DiscoveryDisposition::ValueRefusal.name()));
    assert!(
        hint_text.contains(SeederMapDiscoveryRecoveryAction::InspectQueryAndDeclaration.name())
    );
    assert!(hint_text.contains(SeederMapLocatorHintRejectReason::InvalidLocatorEncoding.name()));

    assert!(deadline_text.contains(SeederMapDiscoveryErrorKind::CallDeadlineExpired.name()));
    assert!(deadline_text.contains(DiscoveryDisposition::PreEffectFailure.name()));
    assert!(
        deadline_text.contains(SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget.name())
    );
    assert!(deadline_text.contains(ClockOperationKind::RetryBackoffWait.name()));
    assert!(deadline_text.contains("4200"));

    assert!(chain_text.contains(SeederMapDiscoveryErrorKind::InnerChain.name()));
    assert!(chain_text.contains(DiscoveryDisposition::PreEffectFailure.name()));
    assert!(
        chain_text.contains(SeederMapDiscoveryRecoveryAction::FollowChainQuorumGuidance.name())
    );
    assert!(chain_text.contains(ChainOperation::ReadDeploymentAndLocators.name()));
    assert!(chain_text.contains(&inner_chain_text));

    assert!(clock_text.contains(SeederMapDiscoveryErrorKind::InnerClock.name()));
    assert!(clock_text.contains(DiscoveryDisposition::PreEffectFailure.name()));
    assert!(
        clock_text.contains(SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget.name())
    );
    assert!(clock_text.contains(ClockOperationKind::RetryBackoffWait.name()));
    assert!(clock_text.contains(&inner_clock_text));
} // display_renders_canonical_spellings_and_inner_display_without_debug_tokens

/// Covers: SW-02@v2, BRANCH-ERROR-SOURCE-INNER-CHAIN, BRANCH-ERROR-SOURCE-INNER-CLOCK, BRANCH-ERROR-SOURCE-LOCAL-NONE
/// Contract: std::error::Error::source returns Some(&ChainError) on InnerChain, Some(&ClockError) on InnerClock, and None on all four local variants.
/// Arrange: all six SeederMapDiscoveryError variants with member-sourced inner ChainError and ClockError.
/// Act: call std::error::Error::source() on each variant and downcast inner sources to ChainError and ClockError.
/// Assert: InnerChain downcasts to &ChainError, InnerClock downcasts to &ClockError, and all four local variants return None.
#[test]
fn std_error_source_exposes_inner_chain_or_clock_and_none_for_local_variants() {
    // Arrange
    let chain_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
        chain_error: Some(Box::new(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::PreEffectFailure),
            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                    operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
                    code: Some(55_u16),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        }))),
        ..Default::default()
    });
    let clock_err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
        kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
        clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(
                build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                    operation: Some(ClockOperationKind::RetryBackoffWait),
                    diagnostic_code: Some(66_u32),
                }),
            )),
        })),
        ..Default::default()
    });
    let local_variants = [
        build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
            kind: Some(SeederMapDiscoveryErrorKind::DeploymentLocatorQuery),
            ..Default::default()
        }),
        build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
            kind: Some(SeederMapDiscoveryErrorKind::SettlementTierFloor),
            ..Default::default()
        }),
        build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
            kind: Some(SeederMapDiscoveryErrorKind::MalformedLocatorHint),
            ..Default::default()
        }),
        build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
            kind: Some(SeederMapDiscoveryErrorKind::CallDeadlineExpired),
            ..Default::default()
        }),
    ];

    // Act
    let chain_source = chain_err
        .source()
        .and_then(|err| err.downcast_ref::<ChainError>());
    let clock_source = clock_err
        .source()
        .and_then(|err| err.downcast_ref::<ClockError>());
    let local_sources: Vec<bool> = local_variants
        .iter()
        .map(|err| err.source().is_none())
        .collect();

    // Assert
    assert!(chain_source.is_some());
    assert_eq!(chain_source, chain_err.chain_error());
    assert!(clock_source.is_some());
    assert_eq!(clock_source, clock_err.clock_error());
    assert_eq!(local_sources, vec![true, true, true, true]);
} // std_error_source_exposes_inner_chain_or_clock_and_none_for_local_variants
