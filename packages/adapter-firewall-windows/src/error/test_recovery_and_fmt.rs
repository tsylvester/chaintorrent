//! Unit tests for single-use `FirewallPresenceNonce` inspection, `KeyedDigest` fingerprinting, consuming recovery, `into_firewall_error` lifting, outer equality, and secret-free formatting.

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActivePresenceForm, FirewallDeclarationError,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPresenceSlotFormDescriptor,
    build_firewall_presence_nonce,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
    FirewallUnconsumedDigestParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, PostCustodyMemberErrorParamsOverrides,
    PreCustodyMemberErrorParamsOverrides, build_post_custody_member_error_params,
    build_pre_custody_member_error_params,
};

use super::interface::{
    WindowsFirewallComHresult, WindowsFirewallComHresultConstructorParams,
    WindowsFirewallComOperation, WindowsFirewallError, WindowsFirewallErrorCause,
    WindowsFirewallErrorConstructionError, WindowsFirewallErrorDomain, WindowsFirewallErrorSplit,
    WindowsFirewallFailureKind, WindowsFirewallIdempotencyStoreFailureParams,
    WindowsFirewallPostCustodyLocalParams, WindowsFirewallPreEffectLocalParams,
    WindowsFirewallStoreOnlyFailureParams,
};
use super::mock::{
    WindowsFirewallErrorConstructorParamsOverrides, WindowsFirewallErrorSplitOverrides,
    WindowsFirewallLocalDetailConstructorParamsOverrides, build_windows_firewall_error,
    build_windows_firewall_error_split, build_windows_firewall_local_detail,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME, BRANCH-ERROR-UNCONSUMED-PRESENCE-NONE
/// Contract: pre-effect errors carrying Some(nonce) expose presence descriptors non-consumingly and move the nonce out intact via into_unconsumed_presence_nonce and split_unconsumed_presence_nonce; presence-free and post-custody errors report None across all inspection and extraction methods.
/// Arrange: pre-effect WindowsFirewallError with a 32-byte nonce, pre-effect WindowsFirewallError with None, and post-custody WindowsFirewallError.
/// Act: inspect all presence accessors, then consume via into_unconsumed_presence_nonce and split_unconsumed_presence_nonce.
/// Assert: Some arm returns true, exact active/slot/single-use form descriptors, and recovers the exact nonce by move; None and post-custody arms report false and None.
#[test]
fn unconsumed_presence_inspection_and_consuming_recovery_match_presence_state() {
    // Arrange
    assert_send_sync_static::<WindowsFirewallError>();
    assert_send_sync_static::<WindowsFirewallErrorSplit>();
    assert_send_sync_static::<WindowsFirewallErrorConstructionError>();

    let nonce_a = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        nonce_bytes: Some(vec![0x7A_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ..FirewallPresenceNonceConstructorParamsOverrides::default()
    });
    let nonce_b = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        nonce_bytes: Some(vec![0x7A_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ..FirewallPresenceNonceConstructorParamsOverrides::default()
    });
    let expected_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0x7A_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
            ..FirewallPresenceNonceConstructorParamsOverrides::default()
        });

    let with_nonce_for_into =
        build_windows_firewall_error(WindowsFirewallErrorConstructorParamsOverrides {
            unconsumed_presence_nonce: Some(Some(nonce_a)),
            ..WindowsFirewallErrorConstructorParamsOverrides::default()
        });
    let with_nonce_for_split =
        build_windows_firewall_error(WindowsFirewallErrorConstructorParamsOverrides {
            unconsumed_presence_nonce: Some(Some(nonce_b)),
            ..WindowsFirewallErrorConstructorParamsOverrides::default()
        });
    let pre_without_nonce =
        build_windows_firewall_error(WindowsFirewallErrorConstructorParamsOverrides {
            unconsumed_presence_nonce: Some(None),
            ..WindowsFirewallErrorConstructorParamsOverrides::default()
        });
    let post_error = build_windows_firewall_error(WindowsFirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::SettledPostEffectFailure),
        unconsumed_presence_nonce: Some(None),
        ..WindowsFirewallErrorConstructorParamsOverrides::default()
    });

    // Act
    let has_some = with_nonce_for_into.has_unconsumed_presence_nonce();
    let active_form = with_nonce_for_into.unconsumed_presence_active_form();
    let slot_form = with_nonce_for_into.unconsumed_presence_slot_form();
    let single_use_form = with_nonce_for_into.unconsumed_single_use_form_descriptor();
    let borrowed_eq = with_nonce_for_into.unconsumed_presence_nonce() == Some(&expected_nonce);
    let moved_nonce = with_nonce_for_into.into_unconsumed_presence_nonce();
    let split = with_nonce_for_split.split_unconsumed_presence_nonce();

    let pre_none_has = pre_without_nonce.has_unconsumed_presence_nonce();
    let pre_none_active = pre_without_nonce.unconsumed_presence_active_form();
    let pre_none_slot = pre_without_nonce.unconsumed_presence_slot_form();
    let pre_none_su = pre_without_nonce.unconsumed_single_use_form_descriptor();
    let pre_none_split = pre_without_nonce.split_unconsumed_presence_nonce();

    let post_has = post_error.has_unconsumed_presence_nonce();
    let post_moved = post_error.into_unconsumed_presence_nonce();

    // Assert
    assert!(has_some);
    assert!(borrowed_eq);
    assert_eq!(
        active_form,
        Some(FirewallActivePresenceForm::SingleUsePresenceNonce32)
    );
    assert_eq!(
        slot_form,
        Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32)
    );
    assert!(matches!(
        single_use_form,
        Some(SingleUseFormDescriptor::PublicUnscoped {
            declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
            ..
        })
    ));
    assert_eq!(moved_nonce, Some(expected_nonce));
    assert!(!split.error_without_presence.has_unconsumed_presence_nonce());
    assert!(split.unconsumed_presence_nonce.is_some());

    assert!(!pre_none_has);
    assert_eq!(pre_none_active, None);
    assert_eq!(pre_none_slot, None);
    assert_eq!(pre_none_su, None);
    assert!(pre_none_split.unconsumed_presence_nonce.is_none());

    assert!(!post_has);
    assert!(post_moved.is_none());
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST
/// Contract: unconsumed_presence_keyed_digest returns Ok(None) when absent, Err(FirewallDeclarationError) on out-of-bounds digest_key without consuming self, and deterministic Ok(Some(KeyedDigest)) on valid bounds.
/// Arrange: presence-free and presence-bearing WindowsFirewallError values with empty and valid digest keys.
/// Act: invoke unconsumed_presence_keyed_digest across None presence, invalid empty digest_key, and valid digest_key/context.
/// Assert: absent returns Ok(None), empty key returns Err(FirewallDeclarationError) leaving self intact, and valid key produces deterministic Ok(Some(KeyedDigest)).
#[test]
fn unconsumed_presence_keyed_digest_handles_none_refusal_and_valid_bounds() {
    // Arrange
    let without_nonce =
        build_windows_firewall_error(WindowsFirewallErrorConstructorParamsOverrides {
            unconsumed_presence_nonce: Some(None),
            ..WindowsFirewallErrorConstructorParamsOverrides::default()
        });
    let with_nonce =
        build_windows_firewall_error(WindowsFirewallErrorConstructorParamsOverrides::default());
    let valid_key = b"windows-firewall-digest-key-v1";
    let valid_ctx = b"adapter-firewall-windows.error";

    // Act
    let absent_digest = without_nonce
        .unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
            digest_key: &[],
            context: &[],
        })
        .expect("absent presence returns Ok(None) without checking key bounds");
    let refused_digest =
        with_nonce.unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
            digest_key: &[],
            context: valid_ctx,
        });
    let digest_first = with_nonce
        .unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
            digest_key: valid_key,
            context: valid_ctx,
        })
        .expect("valid digest_key and context must succeed");
    let digest_second = with_nonce
        .unconsumed_presence_keyed_digest(FirewallUnconsumedDigestParams {
            digest_key: valid_key,
            context: valid_ctx,
        })
        .expect("repeated non-consuming digest must succeed");

    // Assert
    assert_eq!(absent_digest, None);
    assert!(matches!(
        refused_digest,
        Err(FirewallDeclarationError::SingleUseWrapper(_))
    ));
    assert!(with_nonce.has_unconsumed_presence_nonce());
    assert!(digest_first.is_some());
    assert_eq!(digest_first, digest_second);
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-INTO-FIREWALL-ERROR-PRE-EFFECT, BRANCH-ERROR-INTO-FIREWALL-ERROR-POST-CUSTODY
/// Contract: into_firewall_error hoists unconsumed FirewallPresenceNonce onto FirewallError for pre-effect errors, carries zero unconsumed nonce for post-custody errors, and preserves downcastable &WindowsFirewallError carrying inner IdempotencyStoreError unchanged.
/// Arrange: pre-effect WindowsFirewallError (with inner IdempotencyStoreError + nonce) and post-custody WindowsFirewallError (with inner IdempotencyStoreError).
/// Act: lift both via into_firewall_error() and downcast member_source to WindowsFirewallError.
/// Assert: lifted FirewallError matches disposition and hoisted nonce presence, downcast WindowsFirewallError is presence-free, and inner IdempotencyStoreError is preserved via source() and idempotency_store_error().
#[test]
fn into_firewall_error_lifts_pre_effect_and_post_custody_preserving_inner_store_error() {
    // Arrange
    let pre_store = IdempotencyStoreError::from_pre_custody_member(
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            ..PreCustodyMemberErrorParamsOverrides::default()
        }),
    );
    let post_store = IdempotencyStoreError::from_post_custody_member(
        build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePostCustodyDisposition::SettledPostEffect),
            ..PostCustodyMemberErrorParamsOverrides::default()
        }),
    );
    let nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides::default());

    let pre_err = WindowsFirewallError::try_from_idempotency_store_error(
        WindowsFirewallIdempotencyStoreFailureParams {
            error: pre_store,
            unconsumed_presence_nonce: Some(nonce),
        },
    )
    .expect("pre-effect store error with nonce must succeed");
    let post_err = WindowsFirewallError::from_idempotency_store_without_presence(
        WindowsFirewallStoreOnlyFailureParams { error: post_store },
    );

    // Act
    let lifted_pre = pre_err.into_firewall_error();
    let lifted_post = post_err.into_firewall_error();
    let pre_downcast = lifted_pre
        .downcast_member_source::<WindowsFirewallError>()
        .expect("pre-effect member source must downcast to WindowsFirewallError");
    let post_downcast = lifted_post
        .downcast_member_source::<WindowsFirewallError>()
        .expect("post-custody member source must downcast to WindowsFirewallError");

    // Assert
    assert_eq!(
        lifted_pre.disposition(),
        FirewallDisposition::PreEffectFailure
    );
    assert!(lifted_pre.has_unconsumed_presence_nonce());
    assert!(!pre_downcast.has_unconsumed_presence_nonce());
    assert!(pre_downcast.idempotency_store_error().is_some());
    assert!(
        pre_downcast
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );

    assert_eq!(
        lifted_post.disposition(),
        FirewallDisposition::SettledPostEffectFailure
    );
    assert!(!lifted_post.has_unconsumed_presence_nonce());
    assert!(!post_downcast.has_unconsumed_presence_nonce());
    assert!(post_downcast.idempotency_store_error().is_some());
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: PartialEq/Eq on WindowsFirewallError and WindowsFirewallErrorSplit compare disposition, cause, and constant-time FirewallPresenceNonce equality under test/test-support.
/// Arrange: pairs of WindowsFirewallError and WindowsFirewallErrorSplit with matching and differing dispositions, causes, and nonce bytes.
/// Act: compare equal and unequal pairs via == and !=.
/// Assert: identical pairs compare equal and any mismatch in disposition, cause, or nonce bytes compares unequal.
#[test]
fn outer_equality_compares_disposition_cause_and_presence_nonce() {
    // Arrange
    let make_err = |disp: FirewallPreEffectDisposition, byte: u8| {
        WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
            disposition: disp,
            detail: build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
            ),
            unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![byte; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..FirewallPresenceNonceConstructorParamsOverrides::default()
                },
            )),
        })
    };
    let a = make_err(FirewallPreEffectDisposition::PreEffectFailure, 0x11_u8);
    let b = make_err(FirewallPreEffectDisposition::PreEffectFailure, 0x11_u8);
    let diff_byte = make_err(FirewallPreEffectDisposition::PreEffectFailure, 0x22_u8);
    let diff_disp = make_err(FirewallPreEffectDisposition::ValueRefusal, 0x11_u8);
    let diff_cause =
        WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            detail: build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides {
                    failure_kind: Some(WindowsFirewallFailureKind::ConsentDeniedByOperator),
                    ..WindowsFirewallLocalDetailConstructorParamsOverrides::default()
                },
            ),
            unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0x11_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..FirewallPresenceNonceConstructorParamsOverrides::default()
                },
            )),
        });
    let post_local =
        WindowsFirewallError::from_post_custody_local(WindowsFirewallPostCustodyLocalParams {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            detail: build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
            ),
        });

    let split_a = build_windows_firewall_error_split(WindowsFirewallErrorSplitOverrides::default());
    let split_b = build_windows_firewall_error_split(WindowsFirewallErrorSplitOverrides::default());
    let split_no_nonce = build_windows_firewall_error_split(WindowsFirewallErrorSplitOverrides {
        unconsumed_presence_nonce: Some(None),
        ..WindowsFirewallErrorSplitOverrides::default()
    });

    // Act
    let same_errors = a == b;
    let diff_nonce_ne = a != diff_byte;
    let diff_disp_ne = a != diff_disp;
    let diff_cause_ne = a != diff_cause;
    let diff_arm_ne = a != post_local;
    let same_splits = split_a == split_b;
    let diff_split_nonce_ne = split_a != split_no_nonce;

    // Assert
    assert!(same_errors);
    assert!(diff_nonce_ne);
    assert!(diff_disp_ne);
    assert!(diff_cause_ne);
    assert!(diff_arm_ne);
    assert!(same_splits);
    assert!(diff_split_nonce_ne);
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across WindowsFirewallComHresult, WindowsFirewallLocalDetail, WindowsFirewallErrorCause, WindowsFirewallError, and WindowsFirewallErrorConstructionError emit canonical names, 0x{:08X} HRESULTs, recovery_action, and descriptor-only nonce summaries without ever emitting raw nonce bytes; WindowsFirewallErrorConstructionError::source returns None.
/// Arrange: a WindowsFirewallComHresult (0x80070005), a WindowsFirewallError carrying a recognizable nonce byte pattern (0xDE), and all six WindowsFirewallErrorConstructionError variants.
/// Act: format Debug and Display outputs and inspect Error::source() on construction errors.
/// Assert: formatted outputs contain canonical identifiers, 0x80070005, and recovery_action, never contain hex/decimal secret nonce bytes, and every construction error returns None for source().
#[test]
fn debug_and_display_are_secret_free_and_construction_error_source_is_none() {
    // Arrange
    let hresult = WindowsFirewallComHresult::try_new(WindowsFirewallComHresultConstructorParams {
        raw_code: -2_147_024_891_i32,
    })
    .expect("valid negative HRESULT");
    let detail =
        build_windows_firewall_local_detail(WindowsFirewallLocalDetailConstructorParamsOverrides {
            failure_kind: Some(WindowsFirewallFailureKind::ComApiFault),
            com_operation: Some(Some(WindowsFirewallComOperation::AddRule)),
            hresult: Some(Some(hresult)),
            ..WindowsFirewallLocalDetailConstructorParamsOverrides::default()
        });
    let nonce = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        nonce_bytes: Some(vec![0xDE_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ..FirewallPresenceNonceConstructorParamsOverrides::default()
    });
    let err = WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
        disposition: FirewallPreEffectDisposition::PreEffectFailure,
        detail: detail.clone(),
        unconsumed_presence_nonce: Some(nonce),
    });
    let cause = WindowsFirewallErrorCause::LocalFailure(detail.clone());
    let construction_errors = [
        WindowsFirewallErrorConstructionError::UnknownName {
            domain: WindowsFirewallErrorDomain::FailureKind,
            unrecognized_name: "bad_kind".to_owned(),
        },
        WindowsFirewallErrorConstructionError::UnknownWireCode {
            domain: WindowsFirewallErrorDomain::ComOperation,
            unrecognized_code: 0_u8,
        },
        WindowsFirewallErrorConstructionError::NonFailureHresult { raw_code: 0_i32 },
        WindowsFirewallErrorConstructionError::ComApiFaultRequiresOperationAndHresult,
        WindowsFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
        },
        WindowsFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure,
    ];

    // Act
    let hr_display = format!("{hresult}");
    let detail_display = format!("{detail}");
    let cause_display = format!("{cause}");
    let err_display = format!("{err}");
    let err_debug = format!("{err:?}");

    // Assert
    assert_eq!(hr_display, "0x80070005");
    assert!(detail_display.contains("com_api_fault"));
    assert!(detail_display.contains("add_rule"));
    assert!(detail_display.contains("0x80070005"));
    assert!(cause_display.contains("com_api_fault"));
    assert!(err_display.contains("windows"));
    assert!(err_display.contains("pre_effect_failure"));
    assert!(err_display.contains("retry_pre_effect_with_recovered_inputs"));
    assert!(err_display.contains("single_use_presence_nonce_32"));
    assert!(!err_display.contains("222, 222"));
    assert!(!err_display.to_lowercase().contains("dededede"));
    assert!(!err_debug.contains("222, 222"));
    assert!(!err_debug.to_lowercase().contains("dededede"));

    for construction_err in &construction_errors {
        let rendered = format!("{construction_err}");
        assert!(!rendered.is_empty());
        assert!(construction_err.source().is_none());
    }
}
