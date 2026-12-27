//! Unit tests for [`MacosFirewallError`] boundary and infallible constructors in [`super`].

use std::error::Error;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallDomain, FirewallOperationKind,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPrivilegeScope,
    build_firewall_presence_nonce,
};
use firewall_port::error::{FirewallDisposition, FirewallPostCustodyDisposition};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, ObservedSettlementOutcomeRecordOverrides,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorConstructorParamsOverrides, IdempotencyStorePreCustodyDisposition,
    ReplayedFailureErrorParams, build_idempotency_store_error,
};

use super::interface::{
    MacosFirewallBackendSurface, MacosFirewallCause, MacosFirewallError,
    MacosFirewallErrorConstructionError, MacosFirewallErrorConstructorParams,
    MacosFirewallFailureKind, MacosFirewallIdempotencyStoreErrorParams,
};
use super::mock::{
    MacosFirewallDeclarationErrorParamsOverrides, MacosFirewallErrorConstructorParamsOverrides,
    MacosFirewallIdempotencyStoreErrorParamsOverrides,
    MacosFirewallPostCustodyFaultParamsOverrides, MacosFirewallPreEffectFaultParamsOverrides,
    build_macos_firewall_declaration_error_params, build_macos_firewall_error,
    build_macos_firewall_error_constructor_params,
    build_macos_firewall_idempotency_store_error_params,
    build_macos_firewall_post_custody_fault_params, build_macos_firewall_pre_effect_fault_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_replayed_store_error() -> IdempotencyStoreError {
    IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        member_identifier: None,
        observed_outcome: build_observed_settlement_outcome_record(
            ObservedSettlementOutcomeRecordOverrides::default(),
        ),
    })
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-DISPOSITION-FOR-CAUSE, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-PRESENCE-REFUSED, BRANCH-ERROR-TRY-NEW-REPLAYED-STORE-WITH-PRESENCE-REFUSED, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: MacosFirewallError::try_new rejects incompatible disposition/cause pairs, post-custody presence nonces, and replayed-store-failure presence nonces, and accepts every valid combination with pointer-sized stack storage.
/// Arrange: incompatible consent/privilege/declaration/store-disposition pairings, post-custody with presence nonce, replayed store failure with presence nonce, and valid pre-effect and post-custody params.
/// Act: invoke MacosFirewallError::try_new across every refusal and valid case and check size_of::<MacosFirewallError>() and Send + Sync + 'static bounds.
/// Assert: each invalid case returns the exact MacosFirewallErrorConstructionError variant; valid cases return Ok(error) with size_of == size_of::<usize>() (< 128).
#[test]
fn try_new_enforces_disposition_cause_and_presence_invariants()
-> Result<(), MacosFirewallErrorConstructionError> {
    // Arrange
    let refusal_cases: [(
        &str,
        MacosFirewallErrorConstructorParams,
        MacosFirewallErrorConstructionError,
    ); 6] = [
        (
            "consent_denied_on_post_custody",
            MacosFirewallErrorConstructorParams {
                disposition: FirewallDisposition::SettledPostEffectFailure,
                cause: MacosFirewallCause::ConsentDenied {
                    operation: FirewallOperationKind::ApplyRule,
                    surface: MacosFirewallBackendSurface::ApplicationFirewall,
                },
                unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides::default(),
                )),
            },
            MacosFirewallErrorConstructionError::IncompatibleDispositionForCause {
                failure_kind: MacosFirewallFailureKind::ConsentDenied,
                disposition: FirewallDisposition::SettledPostEffectFailure,
            },
        ),
        (
            "privilege_required_on_ambiguous_in_flight",
            MacosFirewallErrorConstructorParams {
                disposition: FirewallDisposition::AmbiguousInFlightFailure,
                cause: MacosFirewallCause::PrivilegeRequired {
                    operation: FirewallOperationKind::ApplyRule,
                    surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                    required_scope: FirewallPrivilegeScope::ElevatedSystemRule,
                },
                unconsumed_presence_nonce: None,
            },
            MacosFirewallErrorConstructionError::IncompatibleDispositionForCause {
                failure_kind: MacosFirewallFailureKind::PrivilegeRequired,
                disposition: FirewallDisposition::AmbiguousInFlightFailure,
            },
        ),
        (
            "declaration_violation_on_post_custody",
            MacosFirewallErrorConstructorParams {
                disposition: FirewallDisposition::SettledPostEffectFailure,
                cause: MacosFirewallCause::DeclarationViolation(
                    FirewallDeclarationError::UnknownIdentifierName {
                        domain: FirewallDomain::Identifier,
                        unrecognized_name: "bad".to_owned(),
                    },
                ),
                unconsumed_presence_nonce: None,
            },
            MacosFirewallErrorConstructionError::IncompatibleDispositionForCause {
                failure_kind: MacosFirewallFailureKind::DeclarationViolation,
                disposition: FirewallDisposition::SettledPostEffectFailure,
            },
        ),
        (
            "idempotency_store_fault_disposition_mismatch",
            MacosFirewallErrorConstructorParams {
                disposition: FirewallDisposition::PreEffectFailure,
                cause: MacosFirewallCause::IdempotencyStoreFault(Box::new(
                    build_idempotency_store_error(
                        IdempotencyStoreErrorConstructorParamsOverrides {
                            disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                            ..IdempotencyStoreErrorConstructorParamsOverrides::default()
                        },
                    ),
                )),
                unconsumed_presence_nonce: None,
            },
            MacosFirewallErrorConstructionError::IncompatibleDispositionForCause {
                failure_kind: MacosFirewallFailureKind::IdempotencyStoreFault,
                disposition: FirewallDisposition::PreEffectFailure,
            },
        ),
        (
            "post_custody_with_presence_nonce",
            MacosFirewallErrorConstructorParams {
                disposition: FirewallDisposition::AmbiguousInFlightFailure,
                cause: MacosFirewallCause::CallDeadlineElapsed {
                    operation: FirewallOperationKind::ApplyRule,
                    surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                    deadline_millis: 10_000,
                },
                unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides::default(),
                )),
            },
            MacosFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            },
        ),
        (
            "replayed_store_failure_with_presence_nonce",
            MacosFirewallErrorConstructorParams {
                disposition: FirewallDisposition::ValueRefusal,
                cause: MacosFirewallCause::IdempotencyStoreFault(Box::new(
                    build_replayed_store_error(),
                )),
                unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides::default(),
                )),
            },
            MacosFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure,
        ),
    ];
    let valid_pre_params = build_macos_firewall_error_constructor_params(
        MacosFirewallErrorConstructorParamsOverrides::default(),
    );
    let valid_post_params = build_macos_firewall_error_constructor_params(
        MacosFirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::SettledPostEffectFailure),
            cause: Some(MacosFirewallCause::RuleConflict {
                operation: FirewallOperationKind::FinalizeRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
            }),
            unconsumed_presence_nonce: None,
        },
    );

    // Act
    assert_send_sync_static::<MacosFirewallError>();
    assert_send_sync_static::<MacosFirewallCause>();
    assert_send_sync_static::<MacosFirewallErrorConstructionError>();
    let error_size = std::mem::size_of::<MacosFirewallError>();
    let refusal_results: Vec<_> = refusal_cases
        .into_iter()
        .map(|(label, params, expected)| (label, MacosFirewallError::try_new(params), expected))
        .collect();
    let valid_pre = MacosFirewallError::try_new(valid_pre_params)?;
    let valid_post = MacosFirewallError::try_new(valid_post_params)?;

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    for (label, actual, expected) in refusal_results {
        assert_eq!(actual, Err(expected), "case: {label}");
    }
    assert_eq!(
        valid_pre.disposition(),
        FirewallDisposition::PreEffectFailure
    );
    assert!(valid_pre.has_unconsumed_presence_nonce());
    assert_eq!(
        valid_post.disposition(),
        FirewallDisposition::SettledPostEffectFailure
    );
    assert!(!valid_post.has_unconsumed_presence_nonce());
    Ok(())
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-FROM-PRE-EFFECT-MACOS-FAULT, BRANCH-ERROR-FROM-POST-CUSTODY-MACOS-FAULT, BRANCH-ERROR-FROM-DECLARATION-ERROR, BRANCH-ERROR-FROM-IDEMPOTENCY-STORE-ERROR
/// Contract: Every infallible and store-lifting MacosFirewallError constructor maps dispositions 1-to-1, preserves inner errors unchanged, and enforces single-use presence eligibility on try_from_idempotency_store_error.
/// Arrange: built params for pre-effect macOS fault, post-custody macOS fault, declaration error, and IdempotencyStoreError across all four IdempotencyStoreDisposition arms plus ReplayedFailure.
/// Act: construct MacosFirewallError via each constructor and inspect disposition, failure_kind, backend_surface, inner error references, source(), and presence status.
/// Assert: all dispositions, causes, inner error references, and refusals match exact contracts.
#[test]
fn infallible_and_store_lifting_constructors_preserve_invariants()
-> Result<(), MacosFirewallErrorConstructionError> {
    // Arrange
    let pre_params = build_macos_firewall_pre_effect_fault_params(
        MacosFirewallPreEffectFaultParamsOverrides::default(),
    );
    let post_params = build_macos_firewall_post_custody_fault_params(
        MacosFirewallPostCustodyFaultParamsOverrides::default(),
    );
    let decl_params = build_macos_firewall_declaration_error_params(
        MacosFirewallDeclarationErrorParamsOverrides::default(),
    );
    let expected_decl = decl_params.error.clone();
    let store_cases: [(IdempotencyStoreError, FirewallDisposition); 4] = [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            FirewallDisposition::ValueRefusal,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            FirewallDisposition::PreEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            FirewallDisposition::SettledPostEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            FirewallDisposition::AmbiguousInFlightFailure,
        ),
    ]
    .map(|(store_disp, expected_fw_disp)| {
        (
            build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
                disposition: Some(store_disp),
                ..IdempotencyStoreErrorConstructorParamsOverrides::default()
            }),
            expected_fw_disp,
        )
    });
    let lifted_pre_params = build_macos_firewall_idempotency_store_error_params(
        MacosFirewallIdempotencyStoreErrorParamsOverrides::default(),
    );
    let post_refusal_params = MacosFirewallIdempotencyStoreErrorParams {
        error: build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
            ..IdempotencyStoreErrorConstructorParamsOverrides::default()
        }),
        unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides::default(),
        )),
    };
    let replay_refusal_params = MacosFirewallIdempotencyStoreErrorParams {
        error: build_replayed_store_error(),
        unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides::default(),
        )),
    };

    // Act
    let pre_err = MacosFirewallError::from_pre_effect_macos_fault(pre_params);
    let post_err = MacosFirewallError::from_post_custody_macos_fault(post_params);
    let decl_err = MacosFirewallError::from_declaration_error(decl_params);
    let lifted_store_cases: Vec<_> = store_cases
        .into_iter()
        .map(|(store_error, expected_fw_disp)| {
            (
                MacosFirewallError::from_idempotency_store_error_without_presence(store_error),
                expected_fw_disp,
            )
        })
        .collect();
    let lifted_pre = MacosFirewallError::try_from_idempotency_store_error(lifted_pre_params)?;
    let post_refusal = MacosFirewallError::try_from_idempotency_store_error(post_refusal_params);
    let replay_refusal =
        MacosFirewallError::try_from_idempotency_store_error(replay_refusal_params);
    let built = build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides::default());

    // Assert
    assert_eq!(pre_err.disposition(), FirewallDisposition::PreEffectFailure);
    assert_eq!(
        pre_err.failure_kind(),
        MacosFirewallFailureKind::AnchorUnavailable
    );
    assert!(pre_err.has_unconsumed_presence_nonce());

    assert_eq!(
        post_err.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_err.failure_kind(),
        MacosFirewallFailureKind::CallDeadlineElapsed
    );
    assert!(!post_err.has_unconsumed_presence_nonce());

    assert_eq!(decl_err.disposition(), FirewallDisposition::ValueRefusal);
    assert_eq!(
        decl_err.failure_kind(),
        MacosFirewallFailureKind::DeclarationViolation
    );
    assert_eq!(
        decl_err.backend_surface(),
        MacosFirewallBackendSurface::ApplicationFirewall
    );
    assert_eq!(decl_err.declaration_error(), Some(&expected_decl));
    assert!(decl_err.idempotency_store_error().is_none());
    assert!(decl_err.source().is_some());
    assert!(decl_err.has_unconsumed_presence_nonce());

    for (lifted, expected_fw_disp) in lifted_store_cases {
        assert_eq!(lifted.disposition(), expected_fw_disp);
        assert_eq!(
            lifted.failure_kind(),
            MacosFirewallFailureKind::IdempotencyStoreFault
        );
        assert_eq!(
            lifted.backend_surface(),
            MacosFirewallBackendSurface::IdempotencyCustody
        );
        assert!(!lifted.has_unconsumed_presence_nonce());
        assert!(lifted.idempotency_store_error().is_some());
        assert!(lifted.source().is_some());
    }

    assert_eq!(
        lifted_pre.disposition(),
        FirewallDisposition::PreEffectFailure
    );
    assert!(lifted_pre.has_unconsumed_presence_nonce());
    assert_eq!(
        post_refusal,
        Err(
            MacosFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        replay_refusal,
        Err(MacosFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure)
    );
    assert_eq!(
        built.failure_kind(),
        MacosFirewallFailureKind::AnchorUnavailable
    );
    Ok(())
}
