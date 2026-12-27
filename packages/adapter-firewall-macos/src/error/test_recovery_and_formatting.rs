//! Unit tests for inspection, recovery-action classification, single-use presence recovery, `FirewallError` lifting, outer equality, and secret-free diagnostics in [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActivePresenceForm, FirewallDeclarationError,
    FirewallOperationKind, FirewallPresenceNonceConstructorParamsOverrides,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, build_firewall_presence_nonce,
};
use firewall_port::error::{
    FirewallDisposition, FirewallError, FirewallPostCustodyDisposition,
    FirewallPreEffectDisposition, FirewallRecoveryAction, FirewallUnconsumedDigestParams,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeRecordOverrides, build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorConstructorParamsOverrides, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, LiveLeaseConflictContextOverrides,
    PreCustodyRefusalErrorParams, ReplayedFailureErrorParams, build_already_claimed_output_context,
    build_idempotency_store_error, build_live_lease_conflict_context,
};

use crate::declaration::MACOS_FIREWALL_DECLARATION_IDENTIFIER;

use super::interface::{
    MacosFirewallBackendSurface, MacosFirewallCause, MacosFirewallDeclarationErrorParams,
    MacosFirewallError, MacosFirewallErrorConstructionError, MacosFirewallErrorDomain,
    MacosFirewallErrorSplit, MacosFirewallFailureKind, MacosFirewallLocalCause,
    MacosFirewallPostCustodyCause, MacosFirewallPostCustodyFaultParams,
    MacosFirewallPreEffectFaultParams,
};
use super::mock::{
    MacosFirewallDeclarationErrorParamsOverrides, MacosFirewallErrorConstructorParamsOverrides,
    MacosFirewallErrorSplitOverrides, MacosFirewallPostCustodyFaultParamsOverrides,
    MacosFirewallPreEffectFaultParamsOverrides, build_macos_firewall_declaration_error_params,
    build_macos_firewall_error, build_macos_firewall_error_split,
    build_macos_firewall_post_custody_fault_params, build_macos_firewall_pre_effect_fault_params,
};

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-INSPECT-MACOS-LOCAL, BRANCH-ERROR-INSPECT-DECLARATION-VIOLATION, BRANCH-ERROR-INSPECT-IDEMPOTENCY-STORE-FAULT
/// Contract: MacosFirewallError exposes platform(), disposition(), failure_kind(), backend_surface(), cause(), declaration_error(), idempotency_store_error(), and Error::source() accurately across macOS-local, declaration-violation, and idempotency-store-fault causes.
/// Arrange: one macOS-local error, one DeclarationViolation error, and one IdempotencyStoreFault error.
/// Act: query platform(), cause(), declaration_error(), idempotency_store_error(), and Error::source() on each error.
/// Assert: macOS-local returns None for inner errors and source(); DeclarationViolation exposes declaration_error and source() downcasting to FirewallDeclarationError; IdempotencyStoreFault exposes idempotency_store_error and source() downcasting to IdempotencyStoreError.
#[test]
fn inspection_and_error_source_delegate_by_cause_variant() {
    // Arrange
    let local_err = MacosFirewallError::from_pre_effect_macos_fault(
        build_macos_firewall_pre_effect_fault_params(
            MacosFirewallPreEffectFaultParamsOverrides::default(),
        ),
    );
    let decl_err =
        MacosFirewallError::from_declaration_error(build_macos_firewall_declaration_error_params(
            MacosFirewallDeclarationErrorParamsOverrides::default(),
        ));
    let store_err = MacosFirewallError::from_idempotency_store_error_without_presence(
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides::default()),
    );

    // Act
    let local_platform = local_err.platform();
    let local_kind = local_err.cause().failure_kind();
    let local_decl = local_err.declaration_error();
    let local_store = local_err.idempotency_store_error();
    let local_source = local_err.source();

    let decl_platform = decl_err.platform();
    let decl_inner = decl_err.declaration_error();
    let decl_store = decl_err.idempotency_store_error();
    let decl_source = decl_err.source();

    let store_platform = store_err.platform();
    let store_decl = store_err.declaration_error();
    let store_inner = store_err.idempotency_store_error();
    let store_source = store_err.source();

    // Assert
    assert_eq!(local_platform, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
    assert_eq!(local_kind, MacosFirewallFailureKind::AnchorUnavailable);
    assert!(local_decl.is_none());
    assert!(local_store.is_none());
    assert!(local_source.is_none());

    assert_eq!(decl_platform, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
    assert!(decl_inner.is_some());
    assert!(decl_store.is_none());
    assert!(
        decl_source
            .and_then(|src| src.downcast_ref::<FirewallDeclarationError>())
            .is_some()
    );

    assert_eq!(store_platform, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
    assert!(store_decl.is_none());
    assert!(store_inner.is_some());
    assert!(
        store_source
            .and_then(|src| src.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-RECOVERY-ACTION-CLASSIFICATION
/// Contract: MacosFirewallError::recovery_action classifies every cause and disposition deterministically onto consent-preserving FirewallRecoveryAction variants.
/// Arrange: errors spanning LiveLeaseConflict, AmbiguousInFlightFailure, ReplayedFailure, AlreadyClaimedSingleUseOutput, SettledPostEffectFailure, UnselectedIdentifier, ConsentDenied, PrivilegeRequired, DeclarationViolation, ValueRefusal, and PreEffectFailure local/store faults.
/// Act: call recovery_action() on each constructed error.
/// Assert: each error maps to the exact expected FirewallRecoveryAction variant.
#[test]
fn recovery_action_classifies_all_causes_and_dispositions() {
    // Arrange
    let cases: [(&str, MacosFirewallError, FirewallRecoveryAction); 12] = [
        (
            "live_lease_conflict",
            MacosFirewallError::from_idempotency_store_error_without_presence(
                IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    member_identifier: None,
                    refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                        build_live_lease_conflict_context(
                            LiveLeaseConflictContextOverrides::default(),
                        ),
                    )),
                    unconsumed_single_use_slots: Vec::new(),
                }),
            ),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            "ambiguous_in_flight_failure",
            MacosFirewallError::from_post_custody_macos_fault(
                MacosFirewallPostCustodyFaultParams {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    cause: MacosFirewallPostCustodyCause::CallDeadlineElapsed {
                        operation: FirewallOperationKind::ApplyRule,
                        surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                        deadline_millis: 10_000,
                    },
                },
            ),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            "replayed_failure",
            MacosFirewallError::from_idempotency_store_error_without_presence(
                IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    member_identifier: None,
                    observed_outcome: build_observed_settlement_outcome_record(
                        ObservedSettlementOutcomeRecordOverrides::default(),
                    ),
                }),
            ),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            "already_claimed_single_use_output",
            MacosFirewallError::from_idempotency_store_error_without_presence(
                IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
                    member_identifier: None,
                    refusal: IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(
                        Box::new(build_already_claimed_output_context(Default::default())),
                    ),
                    unconsumed_single_use_slots: Vec::new(),
                }),
            ),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            "settled_post_effect_failure",
            MacosFirewallError::from_post_custody_macos_fault(
                MacosFirewallPostCustodyFaultParams {
                    disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                    cause: MacosFirewallPostCustodyCause::RuleConflict {
                        operation: FirewallOperationKind::FinalizeRule,
                        surface: MacosFirewallBackendSurface::ApplicationFirewall,
                    },
                },
            ),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            "unselected_identifier",
            MacosFirewallError::from_idempotency_store_error_without_presence(
                IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    member_identifier: None,
                    refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                        identifier: IdempotencyStoreIdentifier::Redb,
                    },
                    unconsumed_single_use_slots: Vec::new(),
                }),
            ),
            FirewallRecoveryAction::CheckConfiguredAdapterSelection,
        ),
        (
            "consent_denied",
            MacosFirewallError::from_pre_effect_macos_fault(MacosFirewallPreEffectFaultParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                cause: MacosFirewallLocalCause::ConsentDenied {
                    operation: FirewallOperationKind::ApplyRule,
                    surface: MacosFirewallBackendSurface::ApplicationFirewall,
                },
                unconsumed_presence_nonce: None,
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            "privilege_required",
            MacosFirewallError::from_pre_effect_macos_fault(MacosFirewallPreEffectFaultParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                cause: MacosFirewallLocalCause::PrivilegeRequired {
                    operation: FirewallOperationKind::ApplyRule,
                    surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                    required_scope: FirewallPrivilegeScope::ElevatedSystemRule,
                },
                unconsumed_presence_nonce: None,
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            "declaration_violation",
            MacosFirewallError::from_declaration_error(
                build_macos_firewall_declaration_error_params(
                    MacosFirewallDeclarationErrorParamsOverrides {
                        disposition: Some(FirewallPreEffectDisposition::PreEffectFailure),
                        ..MacosFirewallDeclarationErrorParamsOverrides::default()
                    },
                ),
            ),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            "value_refusal_local",
            MacosFirewallError::from_pre_effect_macos_fault(MacosFirewallPreEffectFaultParams {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                cause: MacosFirewallLocalCause::RuleConflict {
                    operation: FirewallOperationKind::ApplyRule,
                    surface: MacosFirewallBackendSurface::ApplicationFirewall,
                },
                unconsumed_presence_nonce: None,
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            "pre_effect_local_fault",
            MacosFirewallError::from_pre_effect_macos_fault(
                build_macos_firewall_pre_effect_fault_params(
                    MacosFirewallPreEffectFaultParamsOverrides::default(),
                ),
            ),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
        (
            "pre_effect_store_fault",
            MacosFirewallError::from_idempotency_store_error_without_presence(
                build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                    cause: Some(IdempotencyStoreCause::from_member_error(
                        idempotency_store_port::error::build_sample_idempotency_member_error(
                            Default::default(),
                        ),
                    )),
                    ..IdempotencyStoreErrorConstructorParamsOverrides::default()
                }),
            ),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(label, err, expected)| (label, err.recovery_action(), expected))
        .collect();

    // Assert
    for (label, actual, expected) in results {
        assert_eq!(actual, expected, "case: {label}");
    }
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME, BRANCH-ERROR-UNCONSUMED-PRESENCE-NONE, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-NONE, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-REFUSAL, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-VALID
/// Contract: Non-consuming presence inspectors, KMAC256 keyed_digest fingerprinting, into_unconsumed_presence_nonce, and split_unconsumed_presence_nonce handle present and absent nonces without leaking raw nonce bytes.
/// Arrange: one pre-effect error with a 32-byte FirewallPresenceNonce and one post-custody error with no nonce.
/// Act: inspect active_form, slot_form, single_use_form_descriptor, compute keyed_digest with empty/valid keys, split_unconsumed_presence_nonce, and into_unconsumed_presence_nonce.
/// Assert: present error yields exact form descriptors, refuses empty digest_key, computes deterministic 64-byte KeyedDigest, and splits cleanly; absent error yields None across all inspectors and Ok(None) on keyed_digest even with empty key.
#[test]
fn presence_inspection_keyed_digest_and_consuming_recovery() -> Result<(), FirewallDeclarationError>
{
    // Arrange
    let with_nonce = MacosFirewallError::from_pre_effect_macos_fault(
        build_macos_firewall_pre_effect_fault_params(
            MacosFirewallPreEffectFaultParamsOverrides::default(),
        ),
    );
    let without_nonce = MacosFirewallError::from_post_custody_macos_fault(
        build_macos_firewall_post_custody_fault_params(
            MacosFirewallPostCustodyFaultParamsOverrides::default(),
        ),
    );

    // Act
    let with_has_nonce = with_nonce.has_unconsumed_presence_nonce();
    let with_nonce_some = with_nonce.unconsumed_presence_nonce().is_some();
    let with_active_form = with_nonce.unconsumed_presence_active_form();
    let with_slot_form = with_nonce.unconsumed_presence_slot_form();
    let with_single_use_desc = with_nonce.unconsumed_single_use_form_descriptor();
    let bad_digest = with_nonce.unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
        digest_key: &[],
        context: b"macos-test-ctx",
    });
    let intact_after_bad_digest = with_nonce.has_unconsumed_presence_nonce();
    let digest_a = with_nonce.unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
        digest_key: b"test-kmac256-key-material",
        context: b"macos-test-ctx",
    })?;
    let digest_b = with_nonce.unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
        digest_key: b"test-kmac256-key-material",
        context: b"macos-test-ctx",
    })?;
    let split = with_nonce.split_unconsumed_presence_nonce();
    let split_error_has_nonce = split.error_without_presence.has_unconsumed_presence_nonce();
    let split_recovered_some = split.unconsumed_presence_nonce.is_some();
    let consumed_after_split = split
        .error_without_presence
        .into_unconsumed_presence_nonce();

    let without_has_nonce = without_nonce.has_unconsumed_presence_nonce();
    let without_nonce_opt = without_nonce.unconsumed_presence_nonce().is_none();
    let without_active_form = without_nonce.unconsumed_presence_active_form();
    let without_slot_form = without_nonce.unconsumed_presence_slot_form();
    let without_single_use_desc = without_nonce.unconsumed_single_use_form_descriptor();
    let without_digest =
        without_nonce.unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
            digest_key: &[],
            context: &[],
        })?;
    let post_split = without_nonce.split_unconsumed_presence_nonce();

    // Assert
    assert!(with_has_nonce);
    assert!(with_nonce_some);
    assert_eq!(
        with_active_form,
        Some(FirewallActivePresenceForm::SingleUsePresenceNonce32)
    );
    assert_eq!(
        with_slot_form,
        Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32)
    );
    assert_eq!(
        with_single_use_desc,
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
        })
    );
    assert!(bad_digest.is_err());
    assert!(intact_after_bad_digest);
    assert!(digest_a.is_some());
    assert_eq!(digest_a, digest_b);
    assert!(!split_error_has_nonce);
    assert!(split_recovered_some);
    assert!(consumed_after_split.is_none());

    assert!(!without_has_nonce);
    assert!(without_nonce_opt);
    assert!(without_active_form.is_none());
    assert!(without_slot_form.is_none());
    assert!(without_single_use_desc.is_none());
    assert_eq!(without_digest, None);
    assert!(post_split.unconsumed_presence_nonce.is_none());
    Ok(())
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-INTO-FIREWALL-ERROR-PRE-EFFECT, BRANCH-ERROR-INTO-FIREWALL-ERROR-POST-CUSTODY
/// Contract: into_firewall_error and From<MacosFirewallError> for FirewallError lift pre-effect errors with unconsumed presence moved onto FirewallError and post-custody errors with zero presence, preserving downcast_member_source::<MacosFirewallError>() and into_parts().
/// Arrange: one pre-effect MacosFirewallError with an unconsumed presence nonce and one post-custody MacosFirewallError.
/// Act: lift pre-effect via into_firewall_error and post-custody via FirewallError::from, downcast both, and consume pre-effect via into_parts().
/// Assert: pre-effect FirewallError downcasts to MacosFirewallError without inner presence while outer FirewallError carries the nonce and moves it out in into_parts(); post-custody FirewallError downcasts to MacosFirewallError and reports has_unconsumed_presence_nonce() == false.
#[test]
fn into_firewall_error_lifts_pre_effect_and_post_custody_with_downcast() {
    // Arrange
    let pre_err = MacosFirewallError::from_pre_effect_macos_fault(
        build_macos_firewall_pre_effect_fault_params(
            MacosFirewallPreEffectFaultParamsOverrides::default(),
        ),
    );
    let post_err = MacosFirewallError::from_post_custody_macos_fault(
        build_macos_firewall_post_custody_fault_params(
            MacosFirewallPostCustodyFaultParamsOverrides::default(),
        ),
    );

    // Act
    let pre_family = pre_err.into_firewall_error();
    let pre_disposition = pre_family.disposition();
    let pre_has_presence = pre_family.has_unconsumed_presence_nonce();
    let pre_downcast_info = pre_family
        .downcast_member_source::<MacosFirewallError>()
        .map(|inner| (inner.has_unconsumed_presence_nonce(), inner.failure_kind()));
    let parts = pre_family.into_parts();
    let parts_downcast_some = parts
        .cause
        .downcast_member_source::<MacosFirewallError>()
        .is_some();

    let post_family = FirewallError::from(post_err);
    let post_disposition = post_family.disposition();
    let post_has_presence = post_family.has_unconsumed_presence_nonce();
    let post_downcast_kind = post_family
        .downcast_member_source::<MacosFirewallError>()
        .map(MacosFirewallError::failure_kind);

    // Assert
    assert_eq!(pre_disposition, FirewallDisposition::PreEffectFailure);
    assert!(pre_has_presence);
    assert_eq!(
        pre_downcast_info,
        Some((false, MacosFirewallFailureKind::AnchorUnavailable))
    );
    assert_eq!(parts.disposition, FirewallDisposition::PreEffectFailure);
    assert!(parts.unconsumed_presence_nonce.is_some());
    assert!(parts_downcast_some);

    assert_eq!(
        post_disposition,
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert!(!post_has_presence);
    assert_eq!(
        post_downcast_kind,
        Some(MacosFirewallFailureKind::CallDeadlineElapsed)
    );
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-OUTER-EQUALITY-MATCH, BRANCH-ERROR-OUTER-EQUALITY-MISMATCH
/// Contract: PartialEq/Eq on MacosFirewallError and MacosFirewallErrorSplit matches identical disposition, cause, and presence nonces and distinguishes mismatches in any of the three.
/// Arrange: matching and differing MacosFirewallError and MacosFirewallErrorSplit pairs (differing disposition, cause, presence presence/absence, and wrapped nonce bytes).
/// Act: compare matching and mismatching pairs with == and !=.
/// Assert: identical pairs compare equal and every differing pair compares unequal.
#[test]
fn outer_equality_matches_and_detects_mismatches() {
    // Arrange
    let err_a = build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides::default());
    let err_b = build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides::default());
    let diff_disp = build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::ValueRefusal),
        ..MacosFirewallErrorConstructorParamsOverrides::default()
    });
    let diff_cause = build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides {
        cause: Some(MacosFirewallCause::RuleConflict {
            operation: FirewallOperationKind::ApplyRule,
            surface: MacosFirewallBackendSurface::PacketFilterAnchor,
        }),
        ..MacosFirewallErrorConstructorParamsOverrides::default()
    });
    let diff_presence_none =
        build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides {
            unconsumed_presence_nonce: Some(None),
            ..MacosFirewallErrorConstructorParamsOverrides::default()
        });
    let diff_presence_bytes =
        build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides {
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0xA5_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..FirewallPresenceNonceConstructorParamsOverrides::default()
                },
            ))),
            ..MacosFirewallErrorConstructorParamsOverrides::default()
        });
    let split_a = build_macos_firewall_error_split(MacosFirewallErrorSplitOverrides::default());
    let split_b = build_macos_firewall_error_split(MacosFirewallErrorSplitOverrides::default());
    let split_diff = build_macos_firewall_error_split(MacosFirewallErrorSplitOverrides {
        unconsumed_presence_nonce: Some(None),
        ..MacosFirewallErrorSplitOverrides::default()
    });

    // Act
    let same_err = err_a == err_b;
    let disp_ne = err_a != diff_disp;
    let cause_ne = err_a != diff_cause;
    let presence_none_ne = err_a != diff_presence_none;
    let presence_bytes_ne = err_a != diff_presence_bytes;
    let same_split = split_a == split_b;
    let split_ne = split_a != split_diff;

    // Assert
    assert!(same_err);
    assert!(disp_ne);
    assert!(cause_ne);
    assert!(presence_none_ne);
    assert!(presence_bytes_ne);
    assert!(same_split);
    assert!(split_ne);
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY, BRANCH-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// Contract: Debug and Display on MacosFirewallError, Debug on MacosFirewallErrorSplit, and Display/Error::source on MacosFirewallErrorConstructionError emit canonical descriptor-only secret-free diagnostics and never expose raw nonce bytes.
/// Arrange: MacosFirewallError carrying a recognizable 0xDE nonce byte pattern, MacosFirewallError without presence, MacosFirewallErrorSplit, and all five MacosFirewallErrorConstructionError variants.
/// Act: format each value via Display and Debug and query source() on every construction error variant.
/// Assert: formatted strings include canonical platform/surface/kind/disposition/recovery_action names, omit raw hex nonce bytes, and every construction error returns None from Error::source().
#[test]
fn debug_display_and_construction_error_source_are_descriptor_only_and_secret_free() {
    // Arrange
    let sentinel_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0xDE_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
            ..FirewallPresenceNonceConstructorParamsOverrides::default()
        });
    let with_nonce =
        MacosFirewallError::from_pre_effect_macos_fault(MacosFirewallPreEffectFaultParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            cause: MacosFirewallLocalCause::PrivilegeRequired {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                required_scope: FirewallPrivilegeScope::ElevatedSystemRule,
            },
            unconsumed_presence_nonce: Some(sentinel_nonce),
        });
    let without_nonce = MacosFirewallError::from_post_custody_macos_fault(
        build_macos_firewall_post_custody_fault_params(
            MacosFirewallPostCustodyFaultParamsOverrides::default(),
        ),
    );
    let decl_err =
        MacosFirewallError::from_declaration_error(MacosFirewallDeclarationErrorParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            error: build_macos_firewall_declaration_error_params(
                MacosFirewallDeclarationErrorParamsOverrides::default(),
            )
            .error,
            unconsumed_presence_nonce: None,
        });
    let store_err = MacosFirewallError::from_idempotency_store_error_without_presence(
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides::default()),
    );
    let split: MacosFirewallErrorSplit =
        build_macos_firewall_error_split(MacosFirewallErrorSplitOverrides::default());
    let construction_errors = [
        MacosFirewallErrorConstructionError::UnknownIdentifierName {
            domain: MacosFirewallErrorDomain::FailureKind,
            unrecognized_name: "bogus".to_owned(),
        },
        MacosFirewallErrorConstructionError::UnknownWireCode {
            domain: MacosFirewallErrorDomain::BackendSurface,
            unrecognized_code: 0_u8,
        },
        MacosFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
        },
        MacosFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure,
        MacosFirewallErrorConstructionError::IncompatibleDispositionForCause {
            failure_kind: MacosFirewallFailureKind::ConsentDenied,
            disposition: FirewallDisposition::SettledPostEffectFailure,
        },
    ];

    // Act
    let display_with = format!("{with_nonce}");
    let debug_with = format!("{with_nonce:?}");
    let display_without = format!("{without_nonce}");
    let debug_split = format!("{split:?}");
    let display_decl = format!("{decl_err}");
    let display_store = format!("{store_err}");
    let construction_rendered: Vec<_> = construction_errors
        .iter()
        .map(|err| (format!("{err}"), err.source().is_none()))
        .collect();

    // Assert
    for rendered in [&display_with, &debug_with] {
        assert!(rendered.contains("macos"));
        assert!(rendered.contains("packet_filter_anchor"));
        assert!(rendered.contains("privilege_required"));
        assert!(rendered.contains("value_refusal"));
        assert!(rendered.contains("reverify_consented_rule_input"));
        assert!(!rendered.contains("222, 222, 222"));
        assert!(!rendered.contains("dedede"));
    }
    assert!(display_without.contains("unconsumed_presence_nonce=none"));
    assert!(debug_split.contains("MacosFirewallErrorSplit"));
    assert!(display_decl.contains("declaration_violation"));
    assert!(display_store.contains("idempotency_store_fault"));
    for (rendered, source_is_none) in construction_rendered {
        assert!(!rendered.is_empty());
        assert!(source_is_none);
    }
}
