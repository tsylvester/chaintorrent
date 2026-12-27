//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`] owned types and constructor parameters.

use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotIdConstructorParamsOverrides,
    build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, build_credential_store_unconsumed_inputs,
};

use super::interface::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainErrorConstructorParams,
    MacosKeychainErrorSplit, MacosKeychainOsFailureKind, PostCustodyMacosKeychainCause,
    PostCustodyMacosKeychainErrorParams, PreEffectMacosKeychainErrorParams,
};

const DEFAULT_LOCKED_OS_STATUS: i32 = -25308;
const DEFAULT_SYSTEM_CALL_OS_STATUS: i32 = -25291;

/// Optional field overrides for [`build_pre_effect_macos_keychain_error_params`] and [`build_pre_effect_macos_keychain_error`].
#[derive(Default)]
pub struct PreEffectMacosKeychainErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement macOS Keychain cause.
    pub cause: Option<MacosKeychainCause>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`PreEffectMacosKeychainErrorParams`] defaulting to `PreEffectFailure` on `StoreWrappingKey` with `KeychainLocked` and populated unconsumed inputs.
#[must_use]
pub fn build_pre_effect_macos_keychain_error_params(
    overrides: PreEffectMacosKeychainErrorParamsOverrides,
) -> PreEffectMacosKeychainErrorParams {
    PreEffectMacosKeychainErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectCredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        cause: overrides
            .cause
            .unwrap_or_else(|| MacosKeychainCause::OsKeychain {
                kind: MacosKeychainOsFailureKind::KeychainLocked,
                os_status_code: Some(DEFAULT_LOCKED_OS_STATUS),
                target_slot_id: Some(build_wrapping_key_slot_id(
                    WrappingKeySlotIdConstructorParamsOverrides::default(),
                )),
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )
        }),
    }
}

/// Builds a valid pre-effect [`MacosKeychainError`] via [`MacosKeychainError::new_pre_effect`].
#[must_use]
pub fn build_pre_effect_macos_keychain_error(
    overrides: PreEffectMacosKeychainErrorParamsOverrides,
) -> MacosKeychainError {
    MacosKeychainError::new_pre_effect(build_pre_effect_macos_keychain_error_params(overrides))
}

/// Optional field overrides for [`build_post_custody_macos_keychain_error_params`] and [`build_post_custody_macos_keychain_error`].
#[derive(Default)]
pub struct PostCustodyMacosKeychainErrorParamsOverrides {
    /// Optional replacement narrowed post-custody disposition.
    pub disposition: Option<PostCustodyCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement narrowed post-custody cause.
    pub cause: Option<PostCustodyMacosKeychainCause>,
}

/// Builds valid [`PostCustodyMacosKeychainErrorParams`] defaulting to `SettledPostEffectFailure` on `RotateWrappingKey` with `SystemCallFailed`.
#[must_use]
pub fn build_post_custody_macos_keychain_error_params(
    overrides: PostCustodyMacosKeychainErrorParamsOverrides,
) -> PostCustodyMacosKeychainErrorParams {
    PostCustodyMacosKeychainErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        cause: overrides
            .cause
            .unwrap_or_else(|| PostCustodyMacosKeychainCause::OsKeychain {
                kind: MacosKeychainOsFailureKind::SystemCallFailed,
                os_status_code: Some(DEFAULT_SYSTEM_CALL_OS_STATUS),
                target_slot_id: Some(build_wrapping_key_slot_id(
                    WrappingKeySlotIdConstructorParamsOverrides::default(),
                )),
            }),
    }
}

/// Builds a valid post-custody [`MacosKeychainError`] via [`MacosKeychainError::new_post_custody`].
#[must_use]
pub fn build_post_custody_macos_keychain_error(
    overrides: PostCustodyMacosKeychainErrorParamsOverrides,
) -> MacosKeychainError {
    MacosKeychainError::new_post_custody(build_post_custody_macos_keychain_error_params(overrides))
}

/// Optional field overrides for [`build_macos_keychain_error_constructor_params`] and [`build_macos_keychain_error`].
#[derive(Default)]
pub struct MacosKeychainErrorConstructorParamsOverrides {
    /// Optional replacement concrete-independent disposition.
    pub disposition: Option<CredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement macOS Keychain cause.
    pub cause: Option<MacosKeychainCause>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`MacosKeychainErrorConstructorParams`] defaulting to `PreEffectFailure` on `StoreWrappingKey` with `KeychainLocked` and empty unconsumed inputs.
#[must_use]
pub fn build_macos_keychain_error_constructor_params(
    overrides: MacosKeychainErrorConstructorParamsOverrides,
) -> MacosKeychainErrorConstructorParams {
    MacosKeychainErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        cause: overrides
            .cause
            .unwrap_or_else(|| MacosKeychainCause::OsKeychain {
                kind: MacosKeychainOsFailureKind::KeychainLocked,
                os_status_code: Some(DEFAULT_LOCKED_OS_STATUS),
                target_slot_id: Some(build_wrapping_key_slot_id(
                    WrappingKeySlotIdConstructorParamsOverrides::default(),
                )),
            }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(CredentialStoreUnconsumedInputs::empty),
    }
}

/// Builds a validated [`MacosKeychainError`] via [`MacosKeychainError::try_new`], falling back to a default pre-effect error if overrides intentionally violate `try_new` invariants.
#[must_use]
pub fn build_macos_keychain_error(
    overrides: MacosKeychainErrorConstructorParamsOverrides,
) -> MacosKeychainError {
    match MacosKeychainError::try_new(build_macos_keychain_error_constructor_params(overrides)) {
        Ok(error) => error,
        Err(_) => {
            build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                ..Default::default()
            })
        }
    }
}

/// Optional field overrides for [`build_macos_keychain_error_split`].
#[derive(Default)]
pub struct MacosKeychainErrorSplitOverrides {
    /// Optional replacement [`MacosKeychainError`] without unconsumed inputs.
    pub error_without_inputs: Option<MacosKeychainError>,
    /// Optional replacement extracted [`CredentialStoreUnconsumedInputs`].
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds a valid [`MacosKeychainErrorSplit`] pairing a pre-effect error with empty unconsumed inputs and extracted unconsumed wrappers.
#[must_use]
pub fn build_macos_keychain_error_split(
    overrides: MacosKeychainErrorSplitOverrides,
) -> MacosKeychainErrorSplit {
    MacosKeychainErrorSplit {
        error_without_inputs: overrides.error_without_inputs.unwrap_or_else(|| {
            build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                ..Default::default()
            })
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )
        }),
    }
}
