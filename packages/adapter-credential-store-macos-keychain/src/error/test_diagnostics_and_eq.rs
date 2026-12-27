//! Unit tests for secret-free `Debug`/`Display` diagnostics, `MacosKeychainErrorValidationError`, and `test-support` equality.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use credential_store_port::declaration::WrappingKeyWidthClass;
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, build_credential_store_unconsumed_inputs,
};

use super::{
    MacosKeychainCause, MacosKeychainCauseKind, MacosKeychainErrorSplit,
    MacosKeychainErrorSplitOverrides, MacosKeychainErrorValidationError,
    MacosKeychainOsFailureKind, PostCustodyMacosKeychainCause,
    PostCustodyMacosKeychainErrorParamsOverrides, PreEffectMacosKeychainErrorParamsOverrides,
    build_macos_keychain_error_split, build_post_custody_macos_keychain_error,
    build_pre_effect_macos_keychain_error,
};

fn build_sentinel_unconsumed_inputs() -> Result<CredentialStoreUnconsumedInputs, Box<dyn Error>> {
    let secret_form = WrappingKeyWidthClass::Bits256.secret_form_descriptor();
    let single_use_form = WrappingKeyWidthClass::Bits256.single_use_form_descriptor();
    let single_use_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: b"SENTINEL_SINGLE_USE_KEY_BYTES_01".to_vec(),
    })?;
    let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Secret(single_use_secret),
    })?;
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: b"SENTINEL_WRAPPING_SECRET_BYTES02".to_vec(),
    })?;
    Ok(CredentialStoreUnconsumedInputs {
        single_use_wrapping_key: Some(single_use),
        secret_material: Some(secret),
    })
}

/// Covers: CR-07, XA-04@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on MacosKeychainCause, PostCustodyMacosKeychainCause, MacosKeychainError, and MacosKeychainErrorSplit emit actionable non-secret metadata and never leak raw secret bytes.
/// Arrange: a pre-effect MacosKeychainError with sentinel secret bytes, a MacosKeychainErrorSplit with sentinel secret bytes, and a PostCustodyMacosKeychainCause.
/// Act: format Display and Debug for each value.
/// Assert: Display includes adapter_credential_store_macos_keychain, operation, disposition, cause, and recovery names, and no Display or Debug string contains either sentinel secret byte sequence.
#[test]
fn debug_and_display_render_actionable_diagnostics_without_secret_bytes()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let err = build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
        unconsumed_inputs: Some(build_sentinel_unconsumed_inputs()?),
        ..Default::default()
    });
    let split = build_macos_keychain_error_split(MacosKeychainErrorSplitOverrides {
        unconsumed_inputs: Some(build_sentinel_unconsumed_inputs()?),
        ..Default::default()
    });
    let post_cause = PostCustodyMacosKeychainCause::OsKeychain {
        kind: MacosKeychainOsFailureKind::BackendUnavailable,
        os_status_code: Some(-50),
        target_slot_id: None,
    };

    // Act
    let err_display = format!("{err}");
    let err_debug = format!("{err:?}");
    let cause_display = format!("{}", err.cause());
    let cause_debug = format!("{:?}", err.cause());
    let split_debug = format!("{split:?}");
    let post_cause_display = format!("{post_cause}");
    let post_cause_debug = format!("{post_cause:?}");

    // Assert
    assert!(err_display.contains("adapter_credential_store_macos_keychain"));
    assert!(err_display.contains("store_wrapping_key"));
    assert!(err_display.contains("pre_effect_failure"));
    assert!(err_display.contains("keychain_locked"));
    assert!(err_display.contains("verify_keystore_availability"));
    assert!(cause_display.contains("os_keychain"));
    assert!(cause_debug.contains("OsKeychain"));
    assert!(post_cause_display.contains("backend_unavailable"));
    assert!(post_cause_debug.contains("OsKeychain"));
    for rendered in [&err_display, &err_debug, &split_debug] {
        assert!(!rendered.contains("SENTINEL_SINGLE_USE_KEY_BYTES_01"));
        assert!(!rendered.contains("SENTINEL_WRAPPING_SECRET_BYTES02"));
    }
    Ok(())
} // debug_and_display_render_actionable_diagnostics_without_secret_bytes

/// Covers: XA-04@v2, BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: MacosKeychainErrorValidationError Display renders secret-free invariant messages using disposition and cause_kind names, and Error::source returns None for all variants.
/// Arrange: both MacosKeychainErrorValidationError variants.
/// Act: format Display and inspect Error::source() on each variant.
/// Assert: UnconsumedInputsOnPostCustody includes disposition name, PostCustodyDispositionOnLocalPrecondition includes disposition and cause_kind names, and source() is None on both.
#[test]
fn validation_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    let unconsumed_err = MacosKeychainErrorValidationError::UnconsumedInputsOnPostCustody {
        disposition: CredentialStoreDisposition::SettledPostEffectFailure,
    };
    let local_err = MacosKeychainErrorValidationError::PostCustodyDispositionOnLocalPrecondition {
        disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
        cause_kind: MacosKeychainCauseKind::HolderScopeRefused,
    };

    // Act
    let unconsumed_msg = format!("{unconsumed_err}");
    let local_msg = format!("{local_err}");

    // Assert
    assert!(unconsumed_msg.contains("settled_post_effect_failure"));
    assert!(local_msg.contains("ambiguous_in_flight_failure"));
    assert!(local_msg.contains("holder_scope_refused"));
    assert!(unconsumed_err.source().is_none());
    assert!(local_err.source().is_none());
} // validation_error_display_is_secret_free_and_source_is_none

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-TEST-EQ-MATCH-AND-MISMATCH
/// Contract: under test/test-support, PartialEq on MacosKeychainCause, PostCustodyMacosKeychainCause, MacosKeychainError, and MacosKeychainErrorSplit returns true iff all metadata, causes, and unconsumed inputs match, and false on any mismatch.
/// Arrange: identical pairs and mismatched pairs across MacosKeychainCause, PostCustodyMacosKeychainCause, MacosKeychainError, and MacosKeychainErrorSplit.
/// Act: compare matching and mismatched pairs via == and !=.
/// Assert: every identical pair compares equal and every mismatched pair compares unequal.
#[test]
fn test_eq_distinguishes_matching_and_mismatched_causes_errors_and_splits() {
    // Arrange
    let cause_a = MacosKeychainCause::HolderScopeRefused;
    let cause_b = MacosKeychainCause::HolderScopeRefused;
    let cause_diff = MacosKeychainCause::SecretBoundary(SecretWrapperError::ZeroDeclaredByteLength);

    let post_cause_a = PostCustodyMacosKeychainCause::OsKeychain {
        kind: MacosKeychainOsFailureKind::CorruptItem,
        os_status_code: Some(-1),
        target_slot_id: None,
    };
    let post_cause_b = PostCustodyMacosKeychainCause::OsKeychain {
        kind: MacosKeychainOsFailureKind::CorruptItem,
        os_status_code: Some(-1),
        target_slot_id: None,
    };
    let post_cause_diff = PostCustodyMacosKeychainCause::OsKeychain {
        kind: MacosKeychainOsFailureKind::SlotNotFound,
        os_status_code: Some(-1),
        target_slot_id: None,
    };

    let err_a = build_pre_effect_macos_keychain_error(
        PreEffectMacosKeychainErrorParamsOverrides::default(),
    );
    let err_b = build_pre_effect_macos_keychain_error(
        PreEffectMacosKeychainErrorParamsOverrides::default(),
    );
    let err_diff_inputs =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            ..Default::default()
        });
    let err_post = build_post_custody_macos_keychain_error(
        PostCustodyMacosKeychainErrorParamsOverrides::default(),
    );

    let split_a = build_macos_keychain_error_split(MacosKeychainErrorSplitOverrides::default());
    let split_b = build_macos_keychain_error_split(MacosKeychainErrorSplitOverrides::default());
    let split_diff = MacosKeychainErrorSplit {
        error_without_inputs: build_pre_effect_macos_keychain_error(
            PreEffectMacosKeychainErrorParamsOverrides {
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                ..Default::default()
            },
        ),
        unconsumed_inputs: build_credential_store_unconsumed_inputs(
            CredentialStoreUnconsumedInputsOverrides {
                secret_material: Some(None),
                ..Default::default()
            },
        ),
    };

    // Act
    let cause_eq = cause_a == cause_b;
    let cause_ne = cause_a != cause_diff;
    let post_cause_eq = post_cause_a == post_cause_b;
    let post_cause_ne = post_cause_a != post_cause_diff;
    let err_eq = err_a == err_b;
    let err_inputs_ne = err_a != err_diff_inputs;
    let err_arm_ne = err_a != err_post;
    let split_eq = split_a == split_b;
    let split_ne = split_a != split_diff;

    // Assert
    assert!(cause_eq);
    assert!(cause_ne);
    assert!(post_cause_eq);
    assert!(post_cause_ne);
    assert!(err_eq);
    assert!(err_inputs_ne);
    assert!(err_arm_ne);
    assert!(split_eq);
    assert!(split_ne);
} // test_eq_distinguishes_matching_and_mismatched_causes_errors_and_splits
