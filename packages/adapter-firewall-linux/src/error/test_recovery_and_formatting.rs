//! Unit tests for single-use `FirewallPresenceNonce` inspection, `KMAC256` fingerprinting, split recovery, `FirewallError` lifting, outer equality, and descriptor-only formatting in [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActivePresenceForm,
    FirewallDeclarationError, FirewallPresenceNonceConstructorParamsOverrides,
    FirewallPresenceSlotFormDescriptor, build_firewall_presence_nonce,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallUnconsumedDigestParams,
    FirewallUnconsumedDigestParamsOverrides, build_firewall_unconsumed_digest_params,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreErrorOverrides,
    IdempotencyStorePostCustodyDisposition, PostCustodyMemberErrorParams,
    build_idempotency_store_error, build_sample_idempotency_member_error,
};

use super::{
    LinuxFirewallError, LinuxFirewallErrorOverrides, LinuxFirewallErrorSplitOverrides,
    LinuxFirewallFailureKind, LinuxFirewallIdempotencyStoreErrorParamsOverrides,
    LinuxFirewallPreEffectOsFailureKind, build_linux_firewall_declaration_refusal_params,
    build_linux_firewall_error, build_linux_firewall_error_split,
    build_linux_firewall_idempotency_store_error_params,
    build_linux_firewall_post_custody_os_failure_params,
};

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME, BRANCH-ERROR-UNCONSUMED-PRESENCE-NONE
/// Contract: Single-use presence accessors borrow active/slot/single-use form descriptors without consuming self, and into_unconsumed_presence_nonce / split_unconsumed_presence_nonce move the nonce out intact while clearing the remaining error's slot.
/// Arrange: one pre-effect LinuxFirewallError carrying a 64-byte presence nonce, one pre-effect error with None, and one post-custody OS failure.
/// Act: query has_unconsumed_presence_nonce, unconsumed_presence_nonce, unconsumed_presence_active_form, unconsumed_presence_slot_form, and unconsumed_single_use_form_descriptor, then split and extract by move.
/// Assert: present error yields exact 64-byte descriptors and moves Some(nonce) out with error_without_nonce cleared; absent and post-custody errors yield false/None everywhere.
#[test]
fn unconsumed_presence_inspection_split_and_move_recovery_preserve_nonce_custody() {
    // Arrange
    let wide_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64),
            nonce_bytes: Some(vec![0x7B_u8; FIREWALL_PRESENCE_NONCE_WIDE_BYTES]),
        });
    let expected_single_use_form: SingleUseFormDescriptor = wide_nonce.single_use_form_descriptor();
    let with_nonce = build_linux_firewall_error(LinuxFirewallErrorOverrides {
        unconsumed_presence_nonce: Some(Some(wide_nonce)),
        ..LinuxFirewallErrorOverrides::default()
    });
    let with_nonce_for_into = build_linux_firewall_error(LinuxFirewallErrorOverrides::default());
    let without_nonce = build_linux_firewall_error(LinuxFirewallErrorOverrides {
        unconsumed_presence_nonce: Some(None),
        ..LinuxFirewallErrorOverrides::default()
    });
    let post_custody = LinuxFirewallError::from_post_custody_os_failure(
        build_linux_firewall_post_custody_os_failure_params(Default::default()),
    );

    // Act
    let has_some = with_nonce.has_unconsumed_presence_nonce();
    let borrowed_some = with_nonce.unconsumed_presence_nonce().is_some();
    let active_form = with_nonce.unconsumed_presence_active_form();
    let slot_form = with_nonce.unconsumed_presence_slot_form();
    let single_use_form = with_nonce.unconsumed_single_use_form_descriptor();
    let split = with_nonce.split_unconsumed_presence_nonce();
    let moved_nonce = with_nonce_for_into.into_unconsumed_presence_nonce();
    let none_split = without_nonce.split_unconsumed_presence_nonce();
    let post_moved = post_custody.into_unconsumed_presence_nonce();

    // Assert
    assert!(has_some);
    assert!(borrowed_some);
    assert_eq!(
        active_form,
        Some(FirewallActivePresenceForm::SingleUsePresenceNonce64)
    );
    assert_eq!(
        slot_form,
        Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64)
    );
    assert_eq!(single_use_form, Some(expected_single_use_form));
    assert!(!split.error_without_nonce.has_unconsumed_presence_nonce());
    assert!(
        split
            .error_without_nonce
            .unconsumed_presence_nonce()
            .is_none()
    );
    assert_eq!(
        split
            .unconsumed_presence_nonce
            .as_ref()
            .map(|nonce| nonce.active_form()),
        Some(FirewallActivePresenceForm::SingleUsePresenceNonce64)
    );
    assert!(moved_nonce.is_some());

    assert!(
        !none_split
            .error_without_nonce
            .has_unconsumed_presence_nonce()
    );
    assert!(none_split.unconsumed_presence_nonce.is_none());
    assert!(post_moved.is_none());
}

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-NONE, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-REFUSAL, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-VALID
/// Contract: unconsumed_presence_keyed_digest short-circuits Ok(None) when absent (ignoring empty digest_key), surfaces FirewallDeclarationError unchanged on invalid key bounds without consuming self, and returns a deterministic 64-byte KeyedDigest when valid.
/// Arrange: one LinuxFirewallError with None nonce and one with a 32-byte nonce, plus an empty key and a valid 32-byte key/context.
/// Act: invoke unconsumed_presence_keyed_digest on absent error with empty key, on present error with empty key, and twice on present error with valid key/context.
/// Assert: absent returns Ok(None); present with empty key returns exact SingleUseWrapper(SecretWrapper(EmptyDigestKey)) leaving nonce intact; valid calls return identical Ok(Some(KeyedDigest)).
#[test]
fn unconsumed_presence_keyed_digest_handles_none_refusal_and_valid_cases() {
    // Arrange
    let without_nonce = build_linux_firewall_error(LinuxFirewallErrorOverrides {
        unconsumed_presence_nonce: Some(None),
        ..LinuxFirewallErrorOverrides::default()
    });
    let with_nonce = build_linux_firewall_error(LinuxFirewallErrorOverrides::default());
    let empty_key_params = FirewallUnconsumedDigestParams {
        digest_key: &[],
        context: b"linux-firewall-context",
    };
    let valid_key = [0x3C_u8; 32];
    let valid_context = b"linux-firewall-context";
    let valid_params = build_firewall_unconsumed_digest_params(
        &valid_key,
        valid_context,
        FirewallUnconsumedDigestParamsOverrides,
    );

    // Act
    let absent_res = without_nonce.unconsumed_presence_keyed_digest(empty_key_params);
    let refusal_res = with_nonce.unconsumed_presence_keyed_digest(empty_key_params);
    let digest_first = with_nonce
        .unconsumed_presence_keyed_digest(valid_params)
        .expect("valid digest key succeeds");
    let digest_second = with_nonce
        .unconsumed_presence_keyed_digest(valid_params)
        .expect("second non-consuming digest succeeds");

    // Assert
    assert_eq!(absent_res, Ok(None));
    assert_eq!(
        refusal_res,
        Err(FirewallDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        ))
    );
    assert!(with_nonce.has_unconsumed_presence_nonce());
    assert!(digest_first.is_some());
    assert_eq!(digest_first, digest_second);
}

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-INTO-FIREWALL-ERROR-PRE-EFFECT, BRANCH-ERROR-INTO-FIREWALL-ERROR-POST-CUSTODY
/// Contract: into_firewall_error lifts pre-effect errors by hoisting unconsumed FirewallPresenceNonce into FirewallError while boxing error_without_nonce for downcasting (preserving inner IdempotencyStoreError), and lifts post-custody errors with zero unconsumed nonce.
/// Arrange: one pre-effect IdempotencyStoreFailure with a 32-byte nonce and one post-custody SettledPostEffectFailure store error.
/// Act: lift both via into_firewall_error(), downcast both via downcast_member_source::<LinuxFirewallError>(), inspect inner IdempotencyStoreError, and move out the hoisted nonce.
/// Assert: pre-effect FirewallError carries hoisted Some(nonce) and downcasts to LinuxFirewallError with cleared nonce slot and intact inner IdempotencyStoreError; post-custody FirewallError has zero nonce and downcasts cleanly.
#[test]
fn into_firewall_error_lifts_pre_effect_with_hoisted_nonce_and_post_custody_without_nonce() {
    // Arrange
    let pre_store_err = LinuxFirewallError::try_from_idempotency_store(
        build_linux_firewall_idempotency_store_error_params(
            LinuxFirewallIdempotencyStoreErrorParamsOverrides {
                error: Some(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        ..IdempotencyStoreErrorOverrides::default()
                    },
                )),
                ..LinuxFirewallIdempotencyStoreErrorParamsOverrides::default()
            },
        ),
    )
    .expect("pre-effect store error with nonce constructs cleanly");
    let post_store_err = LinuxFirewallError::from_idempotency_store_without_nonce(
        IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
            disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: None,
            source: Box::new(build_sample_idempotency_member_error(Default::default())),
        }),
    );

    // Act
    let pre_firewall = pre_store_err.into_firewall_error();
    let pre_downcast_ok = pre_firewall
        .downcast_member_source::<LinuxFirewallError>()
        .is_some_and(|inner| {
            inner.failure_kind() == LinuxFirewallFailureKind::IdempotencyStoreFailure
                && inner.idempotency_store_error().is_some()
                && !inner.has_unconsumed_presence_nonce()
        });
    let pre_disposition = pre_firewall.disposition();
    let pre_hoisted_nonce = pre_firewall.into_unconsumed_presence_nonce();

    let post_firewall = post_store_err.into_firewall_error();
    let post_downcast_ok = post_firewall
        .downcast_member_source::<LinuxFirewallError>()
        .is_some_and(|inner| {
            inner.failure_kind() == LinuxFirewallFailureKind::IdempotencyStoreFailure
                && inner.disposition() == FirewallDisposition::SettledPostEffectFailure
                && inner.idempotency_store_error().is_some()
                && !inner.has_unconsumed_presence_nonce()
        });
    let post_disposition = post_firewall.disposition();
    let post_nonce = post_firewall.into_unconsumed_presence_nonce();

    // Assert
    assert_eq!(pre_disposition, FirewallDisposition::PreEffectFailure);
    assert!(pre_downcast_ok);
    assert!(pre_hoisted_nonce.is_some());

    assert_eq!(
        post_disposition,
        FirewallDisposition::SettledPostEffectFailure
    );
    assert!(post_downcast_ok);
    assert!(post_nonce.is_none());
}

/// Covers: XA-04@v2, BRANCH-ERROR-OUTER-EQUALITY-MATCH, BRANCH-ERROR-OUTER-EQUALITY-MISMATCH
/// Contract: PartialEq/Eq on LinuxFirewallError and LinuxFirewallErrorSplit return true when arm, inner error/detail, and constant-time presence nonce match, and false on any arm, failure-kind, or nonce-byte mismatch.
/// Arrange: matching pairs of LinuxFirewallError and LinuxFirewallErrorSplit, plus mismatched pairs differing in arm, failure kind, nonce presence, and wrapped nonce byte.
/// Act: compare all matching and mismatched pairs via == and !=.
/// Assert: identical pairs compare equal and every mismatched pair compares not equal.
#[test]
fn outer_equality_matches_identical_values_and_detects_arm_detail_and_nonce_mismatches() {
    // Arrange
    let err_a = build_linux_firewall_error(LinuxFirewallErrorOverrides::default());
    let err_b = build_linux_firewall_error(LinuxFirewallErrorOverrides::default());
    let diff_kind = build_linux_firewall_error(LinuxFirewallErrorOverrides {
        failure_kind: Some(LinuxFirewallPreEffectOsFailureKind::BackendUnavailable),
        ..LinuxFirewallErrorOverrides::default()
    });
    let diff_arm = LinuxFirewallError::from_declaration_refusal(
        build_linux_firewall_declaration_refusal_params(Default::default()),
    );
    let diff_nonce_absent = build_linux_firewall_error(LinuxFirewallErrorOverrides {
        unconsumed_presence_nonce: Some(None),
        ..LinuxFirewallErrorOverrides::default()
    });
    let diff_nonce_bytes = build_linux_firewall_error(LinuxFirewallErrorOverrides {
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(vec![0xEF_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                ..FirewallPresenceNonceConstructorParamsOverrides::default()
            },
        ))),
        ..LinuxFirewallErrorOverrides::default()
    });

    let split_a = build_linux_firewall_error_split(LinuxFirewallErrorSplitOverrides::default());
    let split_b = build_linux_firewall_error_split(LinuxFirewallErrorSplitOverrides::default());
    let split_diff = build_linux_firewall_error_split(LinuxFirewallErrorSplitOverrides {
        unconsumed_presence_nonce: Some(None),
        ..LinuxFirewallErrorSplitOverrides::default()
    });

    // Act
    let err_same = err_a == err_b;
    let err_diff_kind = err_a == diff_kind;
    let err_diff_arm = err_a == diff_arm;
    let err_diff_nonce_absent = err_a == diff_nonce_absent;
    let err_diff_nonce_bytes = err_a == diff_nonce_bytes;
    let split_same = split_a == split_b;
    let split_diff_nonce = split_a == split_diff;

    // Assert
    assert!(err_same);
    assert!(!err_diff_kind);
    assert!(!err_diff_arm);
    assert!(!err_diff_nonce_absent);
    assert!(!err_diff_nonce_bytes);
    assert!(split_same);
    assert!(!split_diff_nonce);
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY
/// Contract: Debug and Display on LinuxFirewallError and LinuxFirewallErrorSplit emit adapter-firewall-linux identifiers, disposition, failure_kind, recovery_action, and descriptor-only nonce metadata, never leaking raw nonce bytes or suggesting disabling the firewall.
/// Arrange: a pre-effect LinuxFirewallError carrying an ASCII-tagged 32-byte nonce ("SECRET_LINUX_NONCE_32_BYTES_TEST"), a post-custody error with no nonce, and a LinuxFirewallErrorSplit.
/// Act: format all values via Debug and Display.
/// Assert: formatted outputs contain canonical identifiers and "none" where absent, never contain raw nonce bytes, and never suggest disabling host firewall protection or bypassing consent.
#[test]
fn debug_and_display_are_descriptor_only_and_never_leak_raw_nonce_bytes() {
    // Arrange
    let raw_marker = b"SECRET_LINUX_NONCE_32_BYTES_TEST";
    assert_eq!(raw_marker.len(), FIREWALL_PRESENCE_NONCE_BYTES);
    let tagged_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(raw_marker.to_vec()),
            ..FirewallPresenceNonceConstructorParamsOverrides::default()
        });
    let pre_err = build_linux_firewall_error(LinuxFirewallErrorOverrides {
        unconsumed_presence_nonce: Some(Some(tagged_nonce)),
        ..LinuxFirewallErrorOverrides::default()
    });
    let post_err = LinuxFirewallError::from_post_custody_os_failure(
        build_linux_firewall_post_custody_os_failure_params(
            super::LinuxFirewallPostCustodyOsFailureParamsOverrides {
                disposition: Some(FirewallPostCustodyDisposition::SettledPostEffectFailure),
                ..Default::default()
            },
        ),
    );
    // Act
    let pre_debug = format!("{pre_err:?}");
    let pre_display = format!("{pre_err}");
    let split = pre_err.split_unconsumed_presence_nonce();
    let split_debug = format!("{split:?}");
    let split_display = format!("{split}");
    let cleared_debug = format!("{:?}", split.error_without_nonce);
    let cleared_display = format!("{}", split.error_without_nonce);
    let post_display = format!("{post_err}");
    let post_debug = format!("{post_err:?}");

    // Assert
    for rendered in [
        &pre_debug,
        &pre_display,
        &split_debug,
        &split_display,
        &cleared_debug,
        &cleared_display,
        &post_display,
        &post_debug,
    ] {
        assert!(!rendered.contains("SECRET_LINUX_NONCE"));
        assert!(!rendered.to_lowercase().contains("disable firewall"));
        assert!(!rendered.to_lowercase().contains("bypass consent"));
    }
    assert!(pre_display.contains("adapter-firewall-linux"));
    assert!(pre_display.contains("pre_effect_failure"));
    assert!(pre_display.contains("consent_denied"));
    assert!(pre_display.contains("retry_pre_effect_with_recovered_inputs"));
    assert!(split_display.contains("hoisted_presence_nonce="));
    assert!(cleared_display.contains("adapter-firewall-linux"));
    assert!(cleared_display.contains("pre_effect_failure"));
    assert!(cleared_display.contains("consent_denied"));
    assert!(cleared_display.contains("retry_pre_effect_with_recovered_inputs"));
    assert!(cleared_display.contains("unconsumed_presence_nonce=none"));
    assert!(post_display.contains("settled_post_effect_failure"));
    assert!(post_display.contains("rule_state_ambiguous"));
    assert!(post_display.contains("inspect_settled_outcome_or_compensate"));
}
