//! Unit tests for `MacosKeychainError` inspection, recovery action mapping, error source chain, drop zeroization, by-move recovery, `CredentialStoreError` lifting, secret-free diagnostics, and test equality.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams, SingleUseWrapperError,
};
use credential_store_port::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeyWidthClass, build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreRecoveryAction, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};

use super::{
    MacosKeychainCause, MacosKeychainCauseKind, MacosKeychainError, MacosKeychainOsFailureKind,
    MacosKeychainSlotPreconditionKind, PostCustodyMacosKeychainErrorParamsOverrides,
    PreEffectMacosKeychainErrorParamsOverrides, build_post_custody_macos_keychain_error,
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

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-INSPECT-AND-IDEMPOTENCY-PROJECTION
/// Contract: MacosKeychainError non-consuming inspectors project disposition, operation_kind, member_identifier (MacosKeychain), cause, cause_kind, OS failure/status, idempotency_source, idempotency_operation_kind, boundary error sources, and unconsumed form descriptors.
/// Arrange: a pre-effect error wrapping an IdempotencyStoreError on AcquireStageLease with populated 256-bit unconsumed inputs, plus a post-custody OS error.
/// Act: invoke all non-consuming inspectors on both errors.
/// Assert: member_identifier is MacosKeychain on both; the pre-effect error projects IdempotencyStore source and AcquireStageLease operation kind and 256-bit unconsumed forms; the post-custody error projects OS failure kind/status and None for idempotency and unconsumed forms.
#[test]
fn inspectors_project_metadata_idempotency_operation_and_unconsumed_forms() {
    // Arrange
    let idem_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
        ..Default::default()
    });
    let pre_err =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            cause: Some(MacosKeychainCause::IdempotencyStore(Box::new(idem_err))),
            ..Default::default()
        });
    let post_err = build_post_custody_macos_keychain_error(
        PostCustodyMacosKeychainErrorParamsOverrides::default(),
    );

    // Act
    let pre_member = pre_err.member_identifier();
    let pre_idem_op = pre_err.idempotency_operation_kind();
    let pre_su_form = pre_err.unconsumed_single_use_form();
    let pre_sec_form = pre_err.unconsumed_secret_form();
    let post_member = post_err.member_identifier();
    let post_os_kind = post_err.os_failure_kind();
    let post_os_status = post_err.os_status_code();

    // Assert
    assert_eq!(pre_member, CredentialStoreIdentifier::MacosKeychain);
    assert_eq!(
        pre_err.cause().cause_kind(),
        MacosKeychainCauseKind::IdempotencyStore
    );
    assert!(pre_err.idempotency_source().is_some());
    assert_eq!(
        pre_idem_op,
        Some(IdempotencyStoreOperationKind::AcquireStageLease)
    );
    assert!(pre_err.idempotency_primitive_source().is_none());
    assert!(pre_err.secret_boundary_source().is_none());
    assert!(pre_err.single_use_boundary_source().is_none());
    assert_eq!(
        pre_su_form,
        Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor())
    );
    assert_eq!(
        pre_sec_form,
        Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor())
    );

    assert_eq!(post_member, CredentialStoreIdentifier::MacosKeychain);
    assert_eq!(
        post_os_kind,
        Some(MacosKeychainOsFailureKind::SystemCallFailed)
    );
    assert_eq!(post_os_status, Some(-25291));
    assert!(post_err.idempotency_source().is_none());
    assert_eq!(post_err.idempotency_operation_kind(), None);
    assert_eq!(post_err.unconsumed_single_use_form(), None);
    assert_eq!(post_err.unconsumed_secret_form(), None);
} // inspectors_project_metadata_idempotency_operation_and_unconsumed_forms

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-RECOVERY-ACTION-MAPPING
/// Contract: MacosKeychainError::recovery_action maps ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure to their exact deterministic CredentialStoreRecoveryAction matching CredentialStoreError.
/// Arrange: four MacosKeychainError instances covering all four dispositions.
/// Act: evaluate recovery_action() on each error and compare with the lifted CredentialStoreError::recovery_action().
/// Assert: ValueRefusal -> InspectInputsWithoutSideEffect, PreEffectFailure -> VerifyKeystoreAvailability, SettledPostEffectFailure -> InspectSettlementOrCompensateSaga, AmbiguousInFlightFailure -> ReconcileLapsedLease, and each matches its lifted CredentialStoreError.
#[test]
fn recovery_action_matches_credential_store_error_across_all_dispositions() {
    // Arrange
    let value_refusal =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            ..Default::default()
        });
    let pre_effect =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
            ..Default::default()
        });
    let settled =
        build_post_custody_macos_keychain_error(PostCustodyMacosKeychainErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
            ..Default::default()
        });
    let ambiguous =
        build_post_custody_macos_keychain_error(PostCustodyMacosKeychainErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        });

    // Act
    let actions = [
        (
            value_refusal.recovery_action(),
            value_refusal
                .into_credential_store_error()
                .recovery_action(),
        ),
        (
            pre_effect.recovery_action(),
            pre_effect.into_credential_store_error().recovery_action(),
        ),
        (
            settled.recovery_action(),
            settled.into_credential_store_error().recovery_action(),
        ),
        (
            ambiguous.recovery_action(),
            ambiguous.into_credential_store_error().recovery_action(),
        ),
    ];

    // Assert
    assert_eq!(
        actions[0],
        (
            CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect,
            CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect
        )
    );
    assert_eq!(
        actions[1],
        (
            CredentialStoreRecoveryAction::VerifyKeystoreAvailability,
            CredentialStoreRecoveryAction::VerifyKeystoreAvailability
        )
    );
    assert_eq!(
        actions[2],
        (
            CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga,
            CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga
        )
    );
    assert_eq!(
        actions[3],
        (
            CredentialStoreRecoveryAction::ReconcileLapsedLease,
            CredentialStoreRecoveryAction::ReconcileLapsedLease
        )
    );
} // recovery_action_matches_credential_store_error_across_all_dispositions

/// Covers: XA-04@v2, BRANCH-ERROR-SOURCE-CHAIN
/// Contract: MacosKeychainError::source returns Some(inner) downcastable to IdempotencyStoreError, IdempotencyPrimitiveError, SecretWrapperError, or SingleUseWrapperError on wrapped arms, and None on OsKeychain, HolderScopeRefused, and SlotPrecondition.
/// Arrange: seven MacosKeychainError instances, one for each MacosKeychainCause arm.
/// Act: inspect std::error::Error::source() and downcast_ref on each wrapped arm.
/// Assert: the four wrapped arms return Some with exact concrete downcast matches, and the three adapter-local arms return None.
#[test]
fn std_error_source_preserves_inner_errors_and_returns_none_for_local_arms() {
    // Arrange
    let slot_id =
        build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides::default());
    let os_err = build_pre_effect_macos_keychain_error(
        PreEffectMacosKeychainErrorParamsOverrides::default(),
    );
    let holder_err =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            cause: Some(MacosKeychainCause::HolderScopeRefused),
            ..Default::default()
        });
    let slot_err =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            cause: Some(MacosKeychainCause::SlotPrecondition {
                kind: MacosKeychainSlotPreconditionKind::MissingSingleUseWrappingKey,
                target_slot_id: slot_id,
            }),
            ..Default::default()
        });
    let idem_store_err =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            cause: Some(MacosKeychainCause::IdempotencyStore(Box::new(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
            ))),
            ..Default::default()
        });
    let idem_prim_err =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            cause: Some(MacosKeychainCause::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroFencingToken,
            )),
            ..Default::default()
        });
    let secret_err =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            cause: Some(MacosKeychainCause::SecretBoundary(
                SecretWrapperError::ZeroDeclaredByteLength,
            )),
            ..Default::default()
        });
    let single_use_err =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            cause: Some(MacosKeychainCause::SingleUseBoundary(
                SingleUseWrapperError::ZeroDeclaredByteLength,
            )),
            ..Default::default()
        });

    // Act
    let idem_store_downcast = idem_store_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreError>());
    let idem_prim_downcast = idem_prim_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let secret_downcast = secret_err
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let single_use_downcast = single_use_err
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());

    // Assert
    assert!(os_err.source().is_none());
    assert!(holder_err.source().is_none());
    assert!(slot_err.source().is_none());
    assert!(idem_store_downcast.is_some());
    assert_eq!(
        idem_prim_downcast,
        Some(&IdempotencyPrimitiveError::ZeroFencingToken)
    );
    assert_eq!(
        secret_downcast,
        Some(&SecretWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        single_use_downcast,
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
} // std_error_source_preserves_inner_errors_and_returns_none_for_local_arms

/// Covers: CR-07, BRANCH-ERROR-DROP-ZEROIZES-UNCONSUMED
/// Contract: dropping an unextracted MacosKeychainError holding CredentialStoreUnconsumedInputs runs Box<MacosKeychainErrorState> drop cleanly to zeroize wrapped buffers.
/// Arrange: a pre-effect MacosKeychainError carrying sentinel SingleUseWrapper and SecretWrapper buffers.
/// Act: confirm has_unconsumed_inputs() is true and drop the error without extracting inputs.
/// Assert: has_unconsumed_inputs() was true before drop and explicit drop completes cleanly without panic.
#[test]
fn dropping_unextracted_error_completes_cleanly_for_zeroizing_unconsumed_inputs()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let inputs = build_sentinel_unconsumed_inputs()?;
    let err = build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
        unconsumed_inputs: Some(inputs),
        ..Default::default()
    });

    // Act
    let had_inputs = err.has_unconsumed_inputs();
    drop(err);

    // Assert
    assert!(had_inputs);
    Ok(())
} // dropping_unextracted_error_completes_cleanly_for_zeroizing_unconsumed_inputs

/// Covers: IW-04, CR-07, BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT
/// Contract: into_unconsumed_inputs moves both unconsumed SingleUseWrapper and SecretWrapper out of a PreEffect MacosKeychainError intact.
/// Arrange: a pre-effect MacosKeychainError carrying sentinel 256-bit single-use and secret wrappers.
/// Act: consume the error via into_unconsumed_inputs().
/// Assert: returned bundle carries Some single-use wrapper with expected descriptor and Some secret wrapper with exact sentinel bytes.
#[test]
fn into_unconsumed_inputs_recovers_pre_effect_wrappers_by_move() -> Result<(), Box<dyn Error>> {
    // Arrange
    let inputs = build_sentinel_unconsumed_inputs()?;
    let err = build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
        unconsumed_inputs: Some(inputs),
        ..Default::default()
    });

    // Act
    let recovered = err.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        recovered.single_use_form_descriptor(),
        Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor())
    );
    assert_eq!(
        recovered
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some(b"SENTINEL_WRAPPING_SECRET_BYTES02".as_slice())
    );
    Ok(())
} // into_unconsumed_inputs_recovers_pre_effect_wrappers_by_move

/// Covers: IW-04, BRANCH-ERROR-INTO-UNCONSUMED-POST-CUSTODY-EMPTY
/// Contract: into_unconsumed_inputs on a PostCustody MacosKeychainError drops the state and returns CredentialStoreUnconsumedInputs::empty().
/// Arrange: a post-custody MacosKeychainError built via test-support builder.
/// Act: consume the error via into_unconsumed_inputs().
/// Assert: returned bundle is empty with both single_use_wrapping_key and secret_material equal to None.
#[test]
fn into_unconsumed_inputs_returns_empty_on_post_custody_error() {
    // Arrange
    let err = build_post_custody_macos_keychain_error(
        PostCustodyMacosKeychainErrorParamsOverrides::default(),
    );

    // Act
    let recovered = err.into_unconsumed_inputs();

    // Assert
    assert!(recovered.is_empty());
    assert!(recovered.single_use_wrapping_key.is_none());
    assert!(recovered.secret_material.is_none());
} // into_unconsumed_inputs_returns_empty_on_post_custody_error

/// Covers: IW-04, CR-07, BRANCH-ERROR-SPLIT-UNCONSUMED-PRE-EFFECT
/// Contract: split_unconsumed_inputs on a PreEffect error extracts unconsumed_inputs by move and returns error_without_inputs preserving disposition, operation_kind, and !Clone IdempotencyStoreError cause with empty inputs.
/// Arrange: a pre-effect MacosKeychainError wrapping an IdempotencyStoreError and sentinel unconsumed inputs.
/// Act: consume the error via split_unconsumed_inputs().
/// Assert: error_without_inputs has has_unconsumed_inputs() == false, preserves PreEffectFailure, StoreWrappingKey, and inner IdempotencyStoreError, and unconsumed_inputs holds the exact sentinel secret bytes.
#[test]
fn split_unconsumed_inputs_preserves_pre_effect_cause_and_extracts_wrappers()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let inputs = build_sentinel_unconsumed_inputs()?;
    let err = build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
        cause: Some(MacosKeychainCause::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
        ))),
        unconsumed_inputs: Some(inputs),
        ..Default::default()
    });

    // Act
    let split = err.split_unconsumed_inputs();

    // Assert
    assert!(!split.error_without_inputs.has_unconsumed_inputs());
    assert_eq!(
        split.error_without_inputs.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert_eq!(
        split.error_without_inputs.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert!(split.error_without_inputs.idempotency_source().is_some());
    assert_eq!(
        split
            .unconsumed_inputs
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some(b"SENTINEL_WRAPPING_SECRET_BYTES02".as_slice())
    );
    Ok(())
} // split_unconsumed_inputs_preserves_pre_effect_cause_and_extracts_wrappers

/// Covers: IW-04, BRANCH-ERROR-SPLIT-UNCONSUMED-POST-CUSTODY
/// Contract: split_unconsumed_inputs on a PostCustody error returns self unchanged alongside CredentialStoreUnconsumedInputs::empty().
/// Arrange: a post-custody MacosKeychainError on RotateWrappingKey.
/// Act: consume the error via split_unconsumed_inputs().
/// Assert: error_without_inputs preserves SettledPostEffectFailure and RotateWrappingKey with has_unconsumed_inputs() == false, and unconsumed_inputs is empty.
#[test]
fn split_unconsumed_inputs_preserves_post_custody_error_with_empty_inputs() {
    // Arrange
    let err = build_post_custody_macos_keychain_error(
        PostCustodyMacosKeychainErrorParamsOverrides::default(),
    );

    // Act
    let split = err.split_unconsumed_inputs();

    // Assert
    assert_eq!(
        split.error_without_inputs.disposition(),
        CredentialStoreDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        split.error_without_inputs.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert!(!split.error_without_inputs.has_unconsumed_inputs());
    assert!(split.unconsumed_inputs.is_empty());
} // split_unconsumed_inputs_preserves_post_custody_error_with_empty_inputs

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-INTO-CREDENTIAL-STORE-ERROR-PRE-EFFECT
/// Contract: into_credential_store_error on a PreEffect MacosKeychainError lifts into a pointer-sized CredentialStoreError bound to MacosKeychain, preserving opaque MacosKeychainError downcast (with inner IdempotencyStoreError) and moved unconsumed_inputs.
/// Arrange: a pre-effect MacosKeychainError wrapping an IdempotencyStoreError and sentinel unconsumed inputs.
/// Act: lift via into_credential_store_error(), downcast via member_source_as::<MacosKeychainError>(), then recover inputs via into_unconsumed_inputs().
/// Assert: lifted error has MacosKeychain member_identifier, PreEffectFailure disposition, has_unconsumed_inputs() == true, downcasts to MacosKeychainError with intact idempotency_source and empty inner inputs, and yields the sentinel secret bytes on into_unconsumed_inputs().
#[test]
fn into_credential_store_error_lifts_pre_effect_with_member_downcast_and_inputs()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let inputs = build_sentinel_unconsumed_inputs()?;
    let err = build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
        cause: Some(MacosKeychainCause::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
        ))),
        unconsumed_inputs: Some(inputs),
        ..Default::default()
    });

    // Act
    let lifted = err.into_credential_store_error();
    let member_id = lifted.member_identifier();
    let disposition = lifted.disposition();
    let has_inputs = lifted.has_unconsumed_inputs();
    let downcast_has_idem = lifted
        .member_source_as::<MacosKeychainError>()
        .is_some_and(|inner| {
            inner.idempotency_source().is_some() && !inner.has_unconsumed_inputs()
        });
    let recovered = lifted.into_unconsumed_inputs();

    // Assert
    assert_eq!(member_id, Some(CredentialStoreIdentifier::MacosKeychain));
    assert_eq!(disposition, CredentialStoreDisposition::PreEffectFailure);
    assert!(has_inputs);
    assert!(downcast_has_idem);
    assert_eq!(
        recovered
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some(b"SENTINEL_WRAPPING_SECRET_BYTES02".as_slice())
    );
    Ok(())
} // into_credential_store_error_lifts_pre_effect_with_member_downcast_and_inputs

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-INTO-CREDENTIAL-STORE-ERROR-POST-CUSTODY
/// Contract: into_credential_store_error on a PostCustody MacosKeychainError lifts into a post-custody CredentialStoreError bound to MacosKeychain with has_unconsumed_inputs() == false and intact member_source_as::<MacosKeychainError>() downcast.
/// Arrange: a post-custody MacosKeychainError on RotateWrappingKey with AmbiguousInFlightFailure.
/// Act: lift via into_credential_store_error() and downcast via member_source_as::<MacosKeychainError>().
/// Assert: lifted error has MacosKeychain member_identifier, AmbiguousInFlightFailure disposition, RotateWrappingKey operation_kind, has_unconsumed_inputs() == false, and downcasts to MacosKeychainError with SystemCallFailed OS failure kind.
#[test]
fn into_credential_store_error_lifts_post_custody_with_member_downcast() {
    // Arrange
    let err =
        build_post_custody_macos_keychain_error(PostCustodyMacosKeychainErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        });

    // Act
    let lifted = err.into_credential_store_error();
    let downcast_os_kind = lifted
        .member_source_as::<MacosKeychainError>()
        .and_then(MacosKeychainError::os_failure_kind);

    // Assert
    assert_eq!(
        lifted.member_identifier(),
        Some(CredentialStoreIdentifier::MacosKeychain)
    );
    assert_eq!(
        lifted.disposition(),
        CredentialStoreDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        lifted.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert!(!lifted.has_unconsumed_inputs());
    assert_eq!(
        downcast_os_kind,
        Some(MacosKeychainOsFailureKind::SystemCallFailed)
    );
} // into_credential_store_error_lifts_post_custody_with_member_downcast
