//! Unit tests for `WindowsFirewallError` constructors, inspection, `Error::source`, and `recovery_action`.

use std::error::Error;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallIdentifier, FirewallOperationKind,
    FirewallPresenceNonceConstructorParamsOverrides, build_firewall_presence_nonce,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
    FirewallRecoveryAction,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyMemberErrorParamsOverrides, PreCustodyMemberErrorParamsOverrides,
    PreCustodyReceiptRefusalErrorParamsOverrides, PreCustodyRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, build_already_claimed_output_context,
    build_key_payload_mismatch_context, build_lease_lapsed_context,
    build_live_lease_conflict_context, build_post_custody_member_error_params,
    build_pre_custody_member_error_params, build_pre_custody_receipt_refusal_error_params,
    build_pre_custody_refusal_error_params, build_record_already_settled_context,
    build_record_not_found_context, build_record_not_settled_context,
    build_replayed_failure_error_params, build_superseded_fencing_token_context,
};

use super::interface::{
    WindowsFirewallDeclarationFailureParams, WindowsFirewallError, WindowsFirewallErrorCause,
    WindowsFirewallErrorCauseKind, WindowsFirewallErrorConstructionError,
    WindowsFirewallErrorConstructorParams, WindowsFirewallFailureKind,
    WindowsFirewallIdempotencyStoreFailureParams, WindowsFirewallPostCustodyLocalParams,
    WindowsFirewallPreEffectLocalParams, WindowsFirewallStoreOnlyFailureParams,
};
use super::mock::{
    WindowsFirewallDeclarationFailureParamsOverrides,
    WindowsFirewallLocalDetailConstructorParamsOverrides,
    WindowsFirewallPostCustodyLocalParamsOverrides, WindowsFirewallPreEffectLocalParamsOverrides,
    WindowsFirewallStoreOnlyFailureParamsOverrides,
    build_windows_firewall_declaration_failure_params, build_windows_firewall_local_detail,
    build_windows_firewall_post_custody_local_params,
    build_windows_firewall_pre_effect_local_params,
    build_windows_firewall_store_only_failure_params,
};

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-PRESENCE-REFUSED, BRANCH-ERROR-TRY-NEW-REPLAYED-STORE-WITH-PRESENCE-REFUSED, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-TRY-FROM-STORE-ERROR, BRANCH-ERROR-INFALLIBLE-CONSTRUCTORS, BRANCH-ERROR-INSPECT-AND-SOURCE
/// Contract: try_new refuses unconsumed presence on post-custody dispositions and inner ReplayedFailure store errors, admits all valid combinations pointer-sized, try_from_idempotency_store_error maps store dispositions and delegates invariants, and infallible constructors + Error::source expose exact platform, disposition, cause, and lower error sources.
/// Arrange: valid local, declaration, and store errors across pre-effect, post-custody, and ReplayedFailure dispositions with presence nonces.
/// Act: exercise try_new (valid and refused), try_from_idempotency_store_error (valid and refused), all four infallible constructors, and inspect getters and Error::source().
/// Assert: refused calls return exact WindowsFirewallErrorConstructionError variants; valid errors are pointer-sized, report FirewallIdentifier::Windows, and expose exact Error::source() downcasting.
#[test]
fn constructors_inspection_and_error_source_enforce_invariants() {
    // Arrange
    let detail = build_windows_firewall_local_detail(
        WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
    );
    let nonce_post =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides::default());
    let nonce_replayed =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides::default());
    let nonce_store_valid =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides::default());
    let nonce_store_refused =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides::default());
    let replayed_store = IdempotencyStoreError::from_replayed_failure(
        build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            ..ReplayedFailureErrorParamsOverrides::default()
        }),
    );
    let pre_store = IdempotencyStoreError::from_pre_custody_member(
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            ..PreCustodyMemberErrorParamsOverrides::default()
        }),
    );
    let post_store = IdempotencyStoreError::from_post_custody_member(
        build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
            ..PostCustodyMemberErrorParamsOverrides::default()
        }),
    );
    let post_store_for_refusal = IdempotencyStoreError::from_post_custody_member(
        build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePostCustodyDisposition::SettledPostEffect),
            ..PostCustodyMemberErrorParamsOverrides::default()
        }),
    );

    // Act
    let post_refused = WindowsFirewallError::try_new(WindowsFirewallErrorConstructorParams {
        disposition: FirewallDisposition::SettledPostEffectFailure,
        cause: WindowsFirewallErrorCause::LocalFailure(detail.clone()),
        unconsumed_presence_nonce: Some(nonce_post),
    });
    let replayed_refused = WindowsFirewallError::try_new(WindowsFirewallErrorConstructorParams {
        disposition: FirewallDisposition::PreEffectFailure,
        cause: WindowsFirewallErrorCause::IdempotencyStore(Box::new(replayed_store)),
        unconsumed_presence_nonce: Some(nonce_replayed),
    });
    let store_post_refused = WindowsFirewallError::try_from_idempotency_store_error(
        WindowsFirewallIdempotencyStoreFailureParams {
            error: post_store_for_refusal,
            unconsumed_presence_nonce: Some(nonce_store_refused),
        },
    );
    let valid_post = WindowsFirewallError::try_new(WindowsFirewallErrorConstructorParams {
        disposition: FirewallDisposition::AmbiguousInFlightFailure,
        cause: WindowsFirewallErrorCause::LocalFailure(detail),
        unconsumed_presence_nonce: None,
    })
    .expect("post-custody without presence must succeed");
    let from_pre_store = WindowsFirewallError::try_from_idempotency_store_error(
        WindowsFirewallIdempotencyStoreFailureParams {
            error: pre_store,
            unconsumed_presence_nonce: Some(nonce_store_valid),
        },
    )
    .expect("pre-effect store error with presence must succeed");
    let from_post_store = WindowsFirewallError::from_idempotency_store_without_presence(
        build_windows_firewall_store_only_failure_params(
            WindowsFirewallStoreOnlyFailureParamsOverrides {
                error: Some(post_store),
            },
        ),
    );
    let from_pre_local = WindowsFirewallError::from_pre_effect_local(
        build_windows_firewall_pre_effect_local_params(
            WindowsFirewallPreEffectLocalParamsOverrides::default(),
        ),
    );
    let from_post_local = WindowsFirewallError::from_post_custody_local(
        build_windows_firewall_post_custody_local_params(
            WindowsFirewallPostCustodyLocalParamsOverrides::default(),
        ),
    );
    let from_decl = WindowsFirewallError::from_declaration_error(
        build_windows_firewall_declaration_failure_params(
            WindowsFirewallDeclarationFailureParamsOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        std::mem::size_of::<WindowsFirewallError>(),
        std::mem::size_of::<usize>()
    );
    assert_eq!(
        post_refused,
        Err(
            WindowsFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        replayed_refused,
        Err(WindowsFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure)
    );
    assert_eq!(
        store_post_refused,
        Err(
            WindowsFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(valid_post.target_platform(), FirewallIdentifier::Windows);
    assert_eq!(
        valid_post.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        valid_post.cause_kind(),
        WindowsFirewallErrorCauseKind::LocalFailure
    );
    assert!(valid_post.source().is_none());
    assert_eq!(
        from_pre_store.disposition(),
        FirewallDisposition::PreEffectFailure
    );
    assert!(from_pre_store.has_unconsumed_presence_nonce());
    assert!(
        from_pre_store
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );
    assert_eq!(
        from_post_store.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert!(!from_post_store.has_unconsumed_presence_nonce());
    assert!(from_post_store.idempotency_store_error().is_some());
    assert_eq!(
        from_pre_local.disposition(),
        FirewallDisposition::PreEffectFailure
    );
    assert!(from_pre_local.local_detail().is_some());
    assert!(from_pre_local.source().is_none());
    assert_eq!(
        from_post_local.disposition(),
        FirewallDisposition::SettledPostEffectFailure
    );
    assert!(!from_post_local.has_unconsumed_presence_nonce());
    assert_eq!(from_decl.disposition(), FirewallDisposition::ValueRefusal);
    assert!(
        from_decl
            .source()
            .and_then(|s| s.downcast_ref::<FirewallDeclarationError>())
            .is_some()
    );
    assert!(from_decl.firewall_declaration_error().is_some());
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-RECOVERY-ACTION
/// Contract: WindowsFirewallError::recovery_action classifies every LocalFailure disposition, FirewallDeclaration, and IdempotencyStore refusal_kind and member-source disposition onto its deterministic consent-preserving FirewallRecoveryAction.
/// Arrange: WindowsFirewallError fixtures covering LocalFailure (pre-effect, settled, ambiguous), FirewallDeclaration, every IdempotencyStoreRefusalKind, and all four member-source IdempotencyStoreDispositions.
/// Act: evaluate recovery_action() on each constructed WindowsFirewallError.
/// Assert: every case returns the exact expected FirewallRecoveryAction.
#[test]
fn recovery_action_classifies_local_declaration_and_all_store_causes() {
    // Arrange
    let local_pre =
        WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides {
                    failure_kind: Some(WindowsFirewallFailureKind::ConsentDeniedByOperator),
                    ..WindowsFirewallLocalDetailConstructorParamsOverrides::default()
                },
            ),
            unconsumed_presence_nonce: None,
        });
    let local_settled =
        WindowsFirewallError::from_post_custody_local(WindowsFirewallPostCustodyLocalParams {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            detail: build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
            ),
        });
    let local_ambiguous =
        WindowsFirewallError::from_post_custody_local(WindowsFirewallPostCustodyLocalParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            detail: build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
            ),
        });
    let decl =
        WindowsFirewallError::from_declaration_error(WindowsFirewallDeclarationFailureParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            error: FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
                operation: FirewallOperationKind::ApplyRule,
            },
            unconsumed_presence_nonce: None,
        });
    let wrap_store = |error: IdempotencyStoreError| {
        WindowsFirewallError::from_idempotency_store_without_presence(
            WindowsFirewallStoreOnlyFailureParams { error },
        )
        .recovery_action()
    };

    let receipt_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        build_pre_custody_receipt_refusal_error_params(
            PreCustodyReceiptRefusalErrorParamsOverrides::default(),
        ),
    );
    let refusal_cases = [
        (
            IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
                build_key_payload_mismatch_context(Default::default()),
            )),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::ALL[0],
            },
            FirewallRecoveryAction::CheckConfiguredAdapterSelection,
        ),
        (
            IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(Default::default()),
            )),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                build_superseded_fencing_token_context(Default::default()),
            )),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(build_lease_lapsed_context(
                Default::default(),
            ))),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                build_record_already_settled_context(Default::default()),
            )),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(Box::new(
                build_already_claimed_output_context(Default::default()),
            )),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                build_record_not_found_context(Default::default()),
            )),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
        (
            IdempotencyStorePreCustodyRefusal::RecordNotSettled(Box::new(
                build_record_not_settled_context(Default::default()),
            )),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
    ];
    let replayed = IdempotencyStoreError::from_replayed_failure(
        build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides::default()),
    );
    let member_cases = [
        (
            IdempotencyStoreError::from_pre_custody_member(build_pre_custody_member_error_params(
                PreCustodyMemberErrorParamsOverrides {
                    disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
                    ..PreCustodyMemberErrorParamsOverrides::default()
                },
            )),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            IdempotencyStoreError::from_pre_custody_member(build_pre_custody_member_error_params(
                PreCustodyMemberErrorParamsOverrides {
                    disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
                    ..PreCustodyMemberErrorParamsOverrides::default()
                },
            )),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
        (
            IdempotencyStoreError::from_post_custody_member(
                build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
                    disposition: Some(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
                    ..PostCustodyMemberErrorParamsOverrides::default()
                }),
            ),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStoreError::from_post_custody_member(
                build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
                    disposition: Some(IdempotencyStorePostCustodyDisposition::SettledPostEffect),
                    ..PostCustodyMemberErrorParamsOverrides::default()
                }),
            ),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
    ];

    // Act
    let local_pre_action = local_pre.recovery_action();
    let local_settled_action = local_settled.recovery_action();
    let local_ambiguous_action = local_ambiguous.recovery_action();
    let decl_action = decl.recovery_action();
    let receipt_action = wrap_store(receipt_err);
    let refusal_results: Vec<(FirewallRecoveryAction, FirewallRecoveryAction)> = refusal_cases
        .into_iter()
        .map(|(refusal, expected_action)| {
            let store_err = IdempotencyStoreError::from_pre_custody_refusal(
                build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
                    refusal: Some(refusal),
                    ..PreCustodyRefusalErrorParamsOverrides::default()
                }),
            );
            (wrap_store(store_err), expected_action)
        })
        .collect();
    let replayed_action = wrap_store(replayed);
    let member_results: Vec<(FirewallRecoveryAction, FirewallRecoveryAction)> = member_cases
        .into_iter()
        .map(|(store_err, expected_action)| (wrap_store(store_err), expected_action))
        .collect();

    // Assert
    assert_eq!(
        local_pre_action,
        FirewallRecoveryAction::ReverifyConsentedRuleInput
    );
    assert_eq!(
        local_settled_action,
        FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
    );
    assert_eq!(
        local_ambiguous_action,
        FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
    );
    assert_eq!(
        decl_action,
        FirewallRecoveryAction::ReverifyConsentedRuleInput
    );
    assert_eq!(
        receipt_action,
        FirewallRecoveryAction::ReverifyConsentedRuleInput
    );
    for (actual, expected_action) in refusal_results {
        assert_eq!(actual, expected_action);
    }
    assert_eq!(
        replayed_action,
        FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
    );
    for (actual, expected_action) in member_results {
        assert_eq!(actual, expected_action);
    }
}
