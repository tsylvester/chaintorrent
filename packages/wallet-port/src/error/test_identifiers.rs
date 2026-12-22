//! Unit tests for closed-set identifier canonical spellings and unknown-name refusals in [`super`].

use super::{
    PostCustodyWalletDisposition, RecoverableWalletDisposition, ReplayedWalletDisposition,
    WalletDisposition, WalletErrorDomain, WalletErrorValidationReason, WalletFailedCapability,
    WalletRecoveryAction,
};

/// Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed identifier variant yields its exact canonical snake-case spelling and round-trips via try_from_name and TryFrom<&str>.
/// Arrange: expected (variant, spelling) tables for all 7 closed identifier sets.
/// Act: query name(self), call try_from_name(spelling), and invoke TryFrom<&str>::try_from(spelling).
/// Assert: every spelling matches literally, narrowed disposition spellings equal their widened WalletDisposition spellings, and both parsers return Ok(variant).
#[test]
fn closed_identifiers_spell_and_admit_all_known_canonical_names() {
    // Arrange
    let domains = [
        (WalletErrorDomain::Domain, "domain"),
        (WalletErrorDomain::Disposition, "disposition"),
        (
            WalletErrorDomain::RecoverableDisposition,
            "recoverable_disposition",
        ),
        (
            WalletErrorDomain::PostCustodyDisposition,
            "post_custody_disposition",
        ),
        (
            WalletErrorDomain::ReplayedDisposition,
            "replayed_disposition",
        ),
        (WalletErrorDomain::FailedCapability, "failed_capability"),
        (WalletErrorDomain::RecoveryAction, "recovery_action"),
    ];
    let dispositions = [
        (WalletDisposition::ValueRefusal, "value_refusal"),
        (WalletDisposition::PreEffectFailure, "pre_effect_failure"),
        (
            WalletDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            WalletDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
    ];
    let recoverable = [
        (RecoverableWalletDisposition::ValueRefusal, "value_refusal"),
        (
            RecoverableWalletDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
    ];
    let post_custody = [
        (
            PostCustodyWalletDisposition::SettledPostEffect,
            "settled_post_effect_failure",
        ),
        (
            PostCustodyWalletDisposition::AmbiguousInFlight,
            "ambiguous_in_flight_failure",
        ),
    ];
    let replayed = [
        (ReplayedWalletDisposition::ValueRefusal, "value_refusal"),
        (
            ReplayedWalletDisposition::SettledPostEffect,
            "settled_post_effect_failure",
        ),
    ];
    let capabilities = [
        (
            WalletFailedCapability::MemberDispatch,
            "wallet_member_dispatch",
        ),
        (
            WalletFailedCapability::ReceiptAndIsolationGate,
            "wallet_receipt_and_isolation_gate",
        ),
        (
            WalletFailedCapability::ActiveSessionInspection,
            "wallet_active_session_inspection",
        ),
        (
            WalletFailedCapability::ExplicitNonceIntentSigning,
            "wallet_explicit_nonce_intent_signing",
        ),
    ];
    let actions = [
        (
            WalletRecoveryAction::SelectConfiguredMember,
            "select_configured_member",
        ),
        (
            WalletRecoveryAction::SwitchChainOrAccount,
            "switch_chain_or_account",
        ),
        (
            WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
            "retry_prompt_or_select_local_custody",
        ),
        (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            "correct_request_or_access_scope",
        ),
        (
            WalletRecoveryAction::InspectTransportOrReconcileKey,
            "inspect_transport_or_reconcile_key",
        ),
    ];

    // Act
    let domain_results: Vec<_> = domains
        .iter()
        .map(|&(v, s)| {
            (
                v,
                s,
                v.name(),
                WalletErrorDomain::try_from_name(s),
                WalletErrorDomain::try_from(s),
            )
        })
        .collect();
    let disposition_results: Vec<_> = dispositions
        .iter()
        .map(|&(v, s)| {
            (
                v,
                s,
                v.name(),
                WalletDisposition::try_from_name(s),
                WalletDisposition::try_from(s),
            )
        })
        .collect();
    let recoverable_results: Vec<_> = recoverable
        .iter()
        .map(|&(v, s)| {
            (
                v,
                s,
                v.name(),
                v.into_disposition().name(),
                RecoverableWalletDisposition::try_from_name(s),
                RecoverableWalletDisposition::try_from(s),
            )
        })
        .collect();
    let post_custody_results: Vec<_> = post_custody
        .iter()
        .map(|&(v, s)| {
            (
                v,
                s,
                v.name(),
                v.into_disposition().name(),
                PostCustodyWalletDisposition::try_from_name(s),
                PostCustodyWalletDisposition::try_from(s),
            )
        })
        .collect();
    let replayed_results: Vec<_> = replayed
        .iter()
        .map(|&(v, s)| {
            (
                v,
                s,
                v.name(),
                v.into_disposition().name(),
                ReplayedWalletDisposition::try_from_name(s),
                ReplayedWalletDisposition::try_from(s),
            )
        })
        .collect();
    let capability_results: Vec<_> = capabilities
        .iter()
        .map(|&(v, s)| {
            (
                v,
                s,
                v.name(),
                WalletFailedCapability::try_from_name(s),
                WalletFailedCapability::try_from(s),
            )
        })
        .collect();
    let action_results: Vec<_> = actions
        .iter()
        .map(|&(v, s)| {
            (
                v,
                s,
                v.name(),
                WalletRecoveryAction::try_from_name(s),
                WalletRecoveryAction::try_from(s),
            )
        })
        .collect();

    // Assert
    assert_eq!(domain_results.len(), WalletErrorDomain::ALL.len());
    for (variant, expected, name, parsed, via_try) in domain_results {
        assert_eq!(name, expected);
        assert_eq!(parsed, Ok(variant));
        assert_eq!(via_try, Ok(variant));
    }
    assert_eq!(disposition_results.len(), WalletDisposition::ALL.len());
    for (variant, expected, name, parsed, via_try) in disposition_results {
        assert_eq!(name, expected);
        assert_eq!(parsed, Ok(variant));
        assert_eq!(via_try, Ok(variant));
    }
    assert_eq!(
        recoverable_results.len(),
        RecoverableWalletDisposition::ALL.len()
    );
    for (variant, expected, name, widened_name, parsed, via_try) in recoverable_results {
        assert_eq!(name, expected);
        assert_eq!(name, widened_name);
        assert_eq!(parsed, Ok(variant));
        assert_eq!(via_try, Ok(variant));
    }
    assert_eq!(
        post_custody_results.len(),
        PostCustodyWalletDisposition::ALL.len()
    );
    for (variant, expected, name, widened_name, parsed, via_try) in post_custody_results {
        assert_eq!(name, expected);
        assert_eq!(name, widened_name);
        assert_eq!(parsed, Ok(variant));
        assert_eq!(via_try, Ok(variant));
    }
    assert_eq!(replayed_results.len(), ReplayedWalletDisposition::ALL.len());
    for (variant, expected, name, widened_name, parsed, via_try) in replayed_results {
        assert_eq!(name, expected);
        assert_eq!(name, widened_name);
        assert_eq!(parsed, Ok(variant));
        assert_eq!(via_try, Ok(variant));
    }
    assert_eq!(capability_results.len(), WalletFailedCapability::ALL.len());
    for (variant, expected, name, parsed, via_try) in capability_results {
        assert_eq!(name, expected);
        assert_eq!(parsed, Ok(variant));
        assert_eq!(via_try, Ok(variant));
    }
    assert_eq!(action_results.len(), WalletRecoveryAction::ALL.len());
    for (variant, expected, name, parsed, via_try) in action_results {
        assert_eq!(name, expected);
        assert_eq!(parsed, Ok(variant));
        assert_eq!(via_try, Ok(variant));
    }
} // closed_identifiers_spell_and_admit_all_known_canonical_names

/// Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: unknown, empty, uppercase, whitespace-padded, or out-of-subset names fail closed with UnknownIdentifierName carrying the exact WalletErrorDomain.
/// Arrange: invalid candidate strings including empty text, uppercase variants, padded names, and cross-subset disposition spellings.
/// Act: invoke try_from_name and TryFrom<&str> across all 7 closed identifier types.
/// Assert: every call returns Err(WalletErrorValidationReason::UnknownIdentifierName { domain, unrecognized_name }).
#[test]
fn closed_identifiers_refuse_unknown_and_non_canonical_names() {
    // Arrange
    let bad_names = ["", " ", "DOMAIN", " value_refusal", "unknown_name"];

    // Act
    let bad_results: Vec<_> = bad_names
        .iter()
        .map(|&bad| {
            (
                bad,
                (
                    WalletErrorDomain::try_from_name(bad),
                    WalletErrorDomain::try_from(bad),
                ),
                (
                    WalletDisposition::try_from_name(bad),
                    WalletDisposition::try_from(bad),
                ),
                (
                    RecoverableWalletDisposition::try_from_name(bad),
                    RecoverableWalletDisposition::try_from(bad),
                ),
                (
                    PostCustodyWalletDisposition::try_from_name(bad),
                    PostCustodyWalletDisposition::try_from(bad),
                ),
                (
                    ReplayedWalletDisposition::try_from_name(bad),
                    ReplayedWalletDisposition::try_from(bad),
                ),
                (
                    WalletFailedCapability::try_from_name(bad),
                    WalletFailedCapability::try_from(bad),
                ),
                (
                    WalletRecoveryAction::try_from_name(bad),
                    WalletRecoveryAction::try_from(bad),
                ),
            )
        })
        .collect();
    let cross_rec = RecoverableWalletDisposition::try_from_name("settled_post_effect_failure");
    let cross_post = PostCustodyWalletDisposition::try_from_name("value_refusal");
    let cross_rep_pre = ReplayedWalletDisposition::try_from_name("pre_effect_failure");
    let cross_rep_amb = ReplayedWalletDisposition::try_from_name("ambiguous_in_flight_failure");

    // Assert
    for (bad, dom, disp, rec, post, rep, cap, act) in bad_results {
        let expected_reason =
            |domain: WalletErrorDomain| WalletErrorValidationReason::UnknownIdentifierName {
                domain,
                unrecognized_name: bad.to_owned(),
            };
        assert_eq!(dom.0, Err(expected_reason(WalletErrorDomain::Domain)));
        assert_eq!(dom.1, Err(expected_reason(WalletErrorDomain::Domain)));
        assert_eq!(disp.0, Err(expected_reason(WalletErrorDomain::Disposition)));
        assert_eq!(disp.1, Err(expected_reason(WalletErrorDomain::Disposition)));
        assert_eq!(
            rec.0,
            Err(expected_reason(WalletErrorDomain::RecoverableDisposition))
        );
        assert_eq!(
            rec.1,
            Err(expected_reason(WalletErrorDomain::RecoverableDisposition))
        );
        assert_eq!(
            post.0,
            Err(expected_reason(WalletErrorDomain::PostCustodyDisposition))
        );
        assert_eq!(
            post.1,
            Err(expected_reason(WalletErrorDomain::PostCustodyDisposition))
        );
        assert_eq!(
            rep.0,
            Err(expected_reason(WalletErrorDomain::ReplayedDisposition))
        );
        assert_eq!(
            rep.1,
            Err(expected_reason(WalletErrorDomain::ReplayedDisposition))
        );
        assert_eq!(
            cap.0,
            Err(expected_reason(WalletErrorDomain::FailedCapability))
        );
        assert_eq!(
            cap.1,
            Err(expected_reason(WalletErrorDomain::FailedCapability))
        );
        assert_eq!(
            act.0,
            Err(expected_reason(WalletErrorDomain::RecoveryAction))
        );
        assert_eq!(
            act.1,
            Err(expected_reason(WalletErrorDomain::RecoveryAction))
        );
    }
    assert_eq!(
        cross_rec,
        Err(WalletErrorValidationReason::UnknownIdentifierName {
            domain: WalletErrorDomain::RecoverableDisposition,
            unrecognized_name: String::from("settled_post_effect_failure"),
        })
    );
    assert_eq!(
        cross_post,
        Err(WalletErrorValidationReason::UnknownIdentifierName {
            domain: WalletErrorDomain::PostCustodyDisposition,
            unrecognized_name: String::from("value_refusal"),
        })
    );
    assert_eq!(
        cross_rep_pre,
        Err(WalletErrorValidationReason::UnknownIdentifierName {
            domain: WalletErrorDomain::ReplayedDisposition,
            unrecognized_name: String::from("pre_effect_failure"),
        })
    );
    assert_eq!(
        cross_rep_amb,
        Err(WalletErrorValidationReason::UnknownIdentifierName {
            domain: WalletErrorDomain::ReplayedDisposition,
            unrecognized_name: String::from("ambiguous_in_flight_failure"),
        })
    );
} // closed_identifiers_refuse_unknown_and_non_canonical_names
