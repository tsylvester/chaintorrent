//! Unit tests for [`LinuxFirewallError`] constructors, inspection, and `Error::source` in [`super`].

use std::error::Error;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallIdentifier, FirewallPresenceNonceConstructorParamsOverrides,
    build_firewall_presence_nonce,
};
use firewall_port::error::{FirewallDisposition, FirewallPostCustodyDisposition};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreCauseKind, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreRefusalKind, ReplayedFailureErrorParams, build_idempotency_store_error,
};

use crate::declaration::{LINUX_FIREWALL_IDENTIFIER, LinuxFirewallDeclarationError};

use super::{
    LinuxFirewallDeclarationRefusalParamsOverrides, LinuxFirewallError,
    LinuxFirewallErrorConstructionError, LinuxFirewallFailureKind,
    LinuxFirewallIdempotencyStoreErrorParamsOverrides,
    LinuxFirewallPortDeclarationRefusalParamsOverrides,
    LinuxFirewallPostCustodyOsFailureParamsOverrides,
    LinuxFirewallPreEffectOsFailureParamsOverrides,
    build_linux_firewall_declaration_refusal_params,
    build_linux_firewall_idempotency_store_error_params,
    build_linux_firewall_port_declaration_refusal_params,
    build_linux_firewall_post_custody_os_failure_params,
    build_linux_firewall_pre_effect_os_failure_params,
};

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-FROM-DECLARATION-REFUSAL, BRANCH-ERROR-FROM-FIREWALL-DECLARATION-REFUSAL, BRANCH-ERROR-FROM-PRE-EFFECT-OS-FAILURE, BRANCH-ERROR-FROM-POST-CUSTODY-OS-FAILURE, BRANCH-ERROR-INSPECT-DECLARATION-AND-OS-ARMS
/// Contract: Infallible declaration and OS constructors build pointer-sized LinuxFirewallError values exposing exact member identifier, disposition, failure kind, typed inner error or OS detail, None for store metadata, and matching Error::source.
/// Arrange: builder params for DeclarationRefusal, FirewallDeclarationRefusal, PreEffectOsFailure, and PostCustodyOsFailure.
/// Act: construct all four LinuxFirewallError arms and inspect member_identifier, disposition, failure_kind, declaration_error, firewall_declaration_error, idempotency_store_* accessors, os_detail, has_unconsumed_presence_nonce, and Error::source.
/// Assert: each arm projects LINUX_FIREWALL_IDENTIFIER, its exact disposition and failure kind, exact typed inner error or OS detail, None for store accessors, and Some(inner) source on declaration arms vs None on OS arms.
#[test]
fn declaration_and_os_constructors_project_exact_metadata_and_error_sources() {
    // Arrange
    let decl_params = build_linux_firewall_declaration_refusal_params(
        LinuxFirewallDeclarationRefusalParamsOverrides::default(),
    );
    let expected_decl_err = decl_params.error.clone();
    let port_decl_params = build_linux_firewall_port_declaration_refusal_params(
        LinuxFirewallPortDeclarationRefusalParamsOverrides::default(),
    );
    let expected_port_err = port_decl_params.error.clone();
    let pre_os_params = build_linux_firewall_pre_effect_os_failure_params(
        LinuxFirewallPreEffectOsFailureParamsOverrides::default(),
    );
    let expected_pre_detail = pre_os_params.detail;
    let post_os_params = build_linux_firewall_post_custody_os_failure_params(
        LinuxFirewallPostCustodyOsFailureParamsOverrides::default(),
    );
    let expected_post_detail = post_os_params.detail;

    // Act
    let decl_err = LinuxFirewallError::from_declaration_refusal(decl_params);
    let port_decl_err = LinuxFirewallError::from_firewall_declaration_refusal(port_decl_params);
    let pre_os_err = LinuxFirewallError::from_pre_effect_os_failure(pre_os_params);
    let post_os_err = LinuxFirewallError::from_post_custody_os_failure(post_os_params);

    // Assert
    assert_eq!(decl_err.member_identifier(), LINUX_FIREWALL_IDENTIFIER);
    assert_eq!(decl_err.member_identifier(), FirewallIdentifier::Linux);
    assert_eq!(decl_err.disposition(), FirewallDisposition::ValueRefusal);
    assert_eq!(
        decl_err.failure_kind(),
        LinuxFirewallFailureKind::DeclarationRefusal
    );
    assert_eq!(decl_err.declaration_error(), Some(&expected_decl_err));
    assert!(decl_err.firewall_declaration_error().is_none());
    assert!(decl_err.idempotency_store_error().is_none());
    assert!(decl_err.idempotency_store_operation_kind().is_none());
    assert!(decl_err.idempotency_store_refusal_kind().is_none());
    assert!(decl_err.idempotency_store_cause_kind().is_none());
    assert!(decl_err.idempotency_store_observed_fact_kind().is_none());
    assert!(decl_err.os_detail().is_none());
    assert!(decl_err.has_unconsumed_presence_nonce());
    let decl_source = decl_err
        .source()
        .and_then(|src| src.downcast_ref::<LinuxFirewallDeclarationError>());
    assert_eq!(decl_source, Some(&expected_decl_err));

    assert_eq!(port_decl_err.member_identifier(), LINUX_FIREWALL_IDENTIFIER);
    assert_eq!(
        port_decl_err.disposition(),
        FirewallDisposition::ValueRefusal
    );
    assert_eq!(
        port_decl_err.failure_kind(),
        LinuxFirewallFailureKind::FirewallDeclarationRefusal
    );
    assert!(port_decl_err.declaration_error().is_none());
    assert_eq!(
        port_decl_err.firewall_declaration_error(),
        Some(&expected_port_err)
    );
    assert!(port_decl_err.idempotency_store_error().is_none());
    assert!(port_decl_err.os_detail().is_none());
    assert!(port_decl_err.has_unconsumed_presence_nonce());
    let port_source = port_decl_err
        .source()
        .and_then(|src| src.downcast_ref::<FirewallDeclarationError>());
    assert_eq!(port_source, Some(&expected_port_err));

    assert_eq!(pre_os_err.member_identifier(), LINUX_FIREWALL_IDENTIFIER);
    assert_eq!(
        pre_os_err.disposition(),
        FirewallDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_os_err.failure_kind(),
        LinuxFirewallFailureKind::ConsentDenied
    );
    assert!(pre_os_err.declaration_error().is_none());
    assert!(pre_os_err.firewall_declaration_error().is_none());
    assert!(pre_os_err.idempotency_store_error().is_none());
    assert_eq!(pre_os_err.os_detail(), Some(expected_pre_detail));
    assert!(pre_os_err.has_unconsumed_presence_nonce());
    assert!(pre_os_err.source().is_none());

    assert_eq!(post_os_err.member_identifier(), LINUX_FIREWALL_IDENTIFIER);
    assert_eq!(
        post_os_err.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_os_err.failure_kind(),
        LinuxFirewallFailureKind::RuleStateAmbiguous
    );
    assert!(post_os_err.declaration_error().is_none());
    assert!(post_os_err.firewall_declaration_error().is_none());
    assert!(post_os_err.idempotency_store_error().is_none());
    assert_eq!(post_os_err.os_detail(), Some(expected_post_detail));
    assert!(!post_os_err.has_unconsumed_presence_nonce());
    assert!(post_os_err.source().is_none());
}

/// Covers: XA-04@v2, BRANCH-ERROR-FROM-STORE-WITHOUT-NONCE, BRANCH-ERROR-TRY-FROM-STORE-VALID, BRANCH-ERROR-INSPECT-IDEMPOTENCY-STORE-ARM
/// Contract: IdempotencyStoreError constructors preserve the inner store error unchanged across all four IdempotencyStoreDisposition values, project store metadata and observed fact kinds, and delegate Error::source to the inner IdempotencyStoreError.
/// Arrange: four IdempotencyStoreError instances covering ValueRefusal, PreEffectFailure (with nonce), SettledPostEffectFailure (without nonce), and AmbiguousInFlightFailure (without nonce), plus a ReplayedFailure without nonce.
/// Act: construct LinuxFirewallError via from_idempotency_store_without_nonce and try_from_idempotency_store and inspect disposition, failure_kind, idempotency_store_* accessors, declaration/os accessors, and Error::source.
/// Assert: all four dispositions map identically to FirewallDisposition, failure_kind is IdempotencyStoreFailure, Error::source downcasts to IdempotencyStoreError, and ReplayedFailure projects ObservedSettlementFactKind.
#[test]
fn idempotency_store_constructors_preserve_inner_error_and_project_metadata() {
    // Arrange
    let pre_params = build_linux_firewall_idempotency_store_error_params(
        LinuxFirewallIdempotencyStoreErrorParamsOverrides {
            error: Some(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                    ..IdempotencyStoreErrorOverrides::default()
                },
            )),
            ..LinuxFirewallIdempotencyStoreErrorParamsOverrides::default()
        },
    );
    let settled_store = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
        ..IdempotencyStoreErrorOverrides::default()
    });
    let ambiguous_store = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
        ..IdempotencyStoreErrorOverrides::default()
    });
    let observed_record = build_observed_settlement_outcome_record(Default::default());
    let expected_fact_kind = observed_record.observed_settlement().fact_kind();
    let replayed_store = IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        observed_outcome: observed_record,
    });

    // Act
    let pre_err = LinuxFirewallError::try_from_idempotency_store(pre_params)
        .expect("pre-effect non-replay store failure admits unconsumed presence nonce");
    let settled_err = LinuxFirewallError::from_idempotency_store_without_nonce(settled_store);
    let ambiguous_err = LinuxFirewallError::try_from_idempotency_store(
        build_linux_firewall_idempotency_store_error_params(
            LinuxFirewallIdempotencyStoreErrorParamsOverrides {
                error: Some(ambiguous_store),
                unconsumed_presence_nonce: Some(None),
            },
        ),
    )
    .expect("post-custody store failure without nonce succeeds");
    let replayed_err = LinuxFirewallError::try_from_idempotency_store(
        build_linux_firewall_idempotency_store_error_params(
            LinuxFirewallIdempotencyStoreErrorParamsOverrides {
                error: Some(replayed_store),
                unconsumed_presence_nonce: Some(None),
            },
        ),
    )
    .expect("replayed store failure without nonce succeeds");

    // Assert
    assert_eq!(pre_err.disposition(), FirewallDisposition::PreEffectFailure);
    assert_eq!(
        pre_err.failure_kind(),
        LinuxFirewallFailureKind::IdempotencyStoreFailure
    );
    assert!(pre_err.has_unconsumed_presence_nonce());
    assert!(pre_err.declaration_error().is_none());
    assert!(pre_err.firewall_declaration_error().is_none());
    assert!(pre_err.os_detail().is_none());
    assert!(pre_err.idempotency_store_error().is_some());
    assert!(pre_err.idempotency_store_operation_kind().is_some());
    assert!(pre_err.idempotency_store_cause_kind().is_some());
    assert!(
        pre_err
            .source()
            .and_then(|src| src.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );

    assert_eq!(
        settled_err.disposition(),
        FirewallDisposition::SettledPostEffectFailure
    );
    assert!(!settled_err.has_unconsumed_presence_nonce());
    assert_eq!(
        settled_err.idempotency_store_cause_kind(),
        Some(IdempotencyStoreCauseKind::MemberSource)
    );

    assert_eq!(
        ambiguous_err.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert!(!ambiguous_err.has_unconsumed_presence_nonce());

    assert_eq!(
        replayed_err.disposition(),
        FirewallDisposition::ValueRefusal
    );
    assert_eq!(
        replayed_err.idempotency_store_operation_kind(),
        Some(IdempotencyStoreOperationKind::AcquireStageLease)
    );
    assert_eq!(
        replayed_err.idempotency_store_refusal_kind(),
        Some(IdempotencyStoreRefusalKind::ReplayedFailure)
    );
    assert_eq!(
        replayed_err.idempotency_store_cause_kind(),
        Some(IdempotencyStoreCauseKind::RefusalDetail)
    );
    assert_eq!(
        replayed_err.idempotency_store_observed_fact_kind(),
        Some(expected_fact_kind)
    );
}

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-TRY-FROM-STORE-POST-CUSTODY-WITH-NONCE-REFUSED, BRANCH-ERROR-TRY-FROM-STORE-REPLAYED-WITH-NONCE-REFUSED
/// Contract: try_from_idempotency_store refuses attaching an unconsumed FirewallPresenceNonce to SettledPostEffectFailure, AmbiguousInFlightFailure, or ReplayedFailure store errors.
/// Arrange: SettledPostEffectFailure, AmbiguousInFlightFailure, and ValueRefusal ReplayedFailure store errors, each paired with Some(FirewallPresenceNonce).
/// Act: call LinuxFirewallError::try_from_idempotency_store on all three combinations.
/// Assert: post-custody cases return exact UnconsumedPresenceOnPostCustodyDisposition variants and replayed failure returns UnconsumedPresenceOnReplayedStoreFailure.
#[test]
fn try_from_idempotency_store_refuses_unconsumed_nonce_on_post_custody_and_replayed_failures() {
    // Arrange
    let settled_params = build_linux_firewall_idempotency_store_error_params(
        LinuxFirewallIdempotencyStoreErrorParamsOverrides {
            error: Some(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    ..IdempotencyStoreErrorOverrides::default()
                },
            )),
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))),
        },
    );
    let ambiguous_params = build_linux_firewall_idempotency_store_error_params(
        LinuxFirewallIdempotencyStoreErrorParamsOverrides {
            error: Some(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
                    ..IdempotencyStoreErrorOverrides::default()
                },
            )),
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))),
        },
    );
    let replayed_store = IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        member_identifier: None,
        observed_outcome: build_observed_settlement_outcome_record(Default::default()),
    });
    let replayed_params = build_linux_firewall_idempotency_store_error_params(
        LinuxFirewallIdempotencyStoreErrorParamsOverrides {
            error: Some(replayed_store),
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))),
        },
    );

    // Act
    let settled_res = LinuxFirewallError::try_from_idempotency_store(settled_params);
    let ambiguous_res = LinuxFirewallError::try_from_idempotency_store(ambiguous_params);
    let replayed_res = LinuxFirewallError::try_from_idempotency_store(replayed_params);

    // Assert
    assert_eq!(
        settled_res,
        Err(
            LinuxFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        ambiguous_res,
        Err(
            LinuxFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            }
        )
    );
    assert_eq!(
        replayed_res,
        Err(LinuxFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure)
    );
}
