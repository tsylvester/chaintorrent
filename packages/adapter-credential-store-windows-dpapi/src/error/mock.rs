//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`] owned types and constructor parameters.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotId, WrappingKeySlotIdConstructorParamsOverrides,
    WrappingKeyWidthClass, build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreDispositionNarrowing,
    CredentialStoreUnconsumedInputs, CredentialStoreUnconsumedInputsOverrides,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
    build_credential_store_unconsumed_inputs,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreErrorOverrides,
    build_idempotency_store_error,
};

use super::identifiers::map_idempotency_disposition;
use super::interface::{
    FromIdempotencyStoreErrorParams, IdempotencyStoreErrorParams, PostCustodyBackendErrorParams,
    PreEffectBackendErrorParams, WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind,
    WindowsDpapiCauseInput, WindowsDpapiError, WindowsDpapiErrorConstructorParams,
    WindowsDpapiErrorSplit,
};

const DEFAULT_WIN32_ERROR_CODE: u32 = 0x8009_000B_u32;

/// Optional field overrides for [`build_windows_dpapi_backend_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsDpapiBackendDetailOverrides {
    /// Optional replacement closed local backend failure classification.
    pub failure_kind: Option<WindowsDpapiBackendFailureKind>,
    /// Optional replacement `Option<WrappingKeySlotId>` (`Some(None)` clears it).
    pub slot_id: Option<Option<WrappingKeySlotId>>,
    /// Optional replacement `Option<WrappingKeyWidthClass>` (`Some(None)` clears it).
    pub expected_width: Option<Option<WrappingKeyWidthClass>>,
    /// Optional replacement `Option<FencingToken>` (`Some(None)` clears it).
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `Option<u32>` Win32 error code (`Some(None)` clears it).
    pub win32_error_code: Option<Option<u32>>,
}

/// Builds a valid secret-free [`WindowsDpapiBackendDetail`] defaulting to `ProtectDataFailed` with a populated slot, 256-bit width, fencing token, and Win32 error code.
#[must_use]
pub fn build_windows_dpapi_backend_detail(
    overrides: WindowsDpapiBackendDetailOverrides,
) -> WindowsDpapiBackendDetail {
    WindowsDpapiBackendDetail {
        failure_kind: overrides
            .failure_kind
            .unwrap_or(WindowsDpapiBackendFailureKind::ProtectDataFailed),
        slot_id: overrides.slot_id.unwrap_or_else(|| {
            Some(build_wrapping_key_slot_id(
                WrappingKeySlotIdConstructorParamsOverrides::default(),
            ))
        }),
        expected_width: overrides
            .expected_width
            .unwrap_or(Some(WrappingKeyWidthClass::Bits256)),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        win32_error_code: overrides
            .win32_error_code
            .unwrap_or(Some(DEFAULT_WIN32_ERROR_CODE)),
    }
}

/// Optional field overrides for [`build_pre_effect_backend_error_params`] and [`build_pre_effect_backend_windows_dpapi_error`].
#[derive(Default)]
pub struct PreEffectBackendErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement secret-free local DPAPI backend detail.
    pub detail: Option<WindowsDpapiBackendDetail>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`PreEffectBackendErrorParams`] defaulting to `PreEffectFailure` on `StoreWrappingKey` with populated unconsumed wrappers.
#[must_use]
pub fn build_pre_effect_backend_error_params(
    overrides: PreEffectBackendErrorParamsOverrides,
) -> PreEffectBackendErrorParams {
    PreEffectBackendErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectCredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        detail: overrides.detail.unwrap_or_else(|| {
            build_windows_dpapi_backend_detail(WindowsDpapiBackendDetailOverrides::default())
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )
        }),
    }
}

/// Builds a valid pre-effect backend [`WindowsDpapiError`] via [`WindowsDpapiError::new_pre_effect_backend`].
#[must_use]
pub fn build_pre_effect_backend_windows_dpapi_error(
    overrides: PreEffectBackendErrorParamsOverrides,
) -> WindowsDpapiError {
    WindowsDpapiError::new_pre_effect_backend(build_pre_effect_backend_error_params(overrides))
}

/// Optional field overrides for [`build_post_custody_backend_error_params`] and [`build_post_custody_backend_windows_dpapi_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostCustodyBackendErrorParamsOverrides {
    /// Optional replacement narrowed post-custody disposition.
    pub disposition: Option<PostCustodyCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement secret-free local DPAPI backend detail.
    pub detail: Option<WindowsDpapiBackendDetail>,
}

/// Builds valid [`PostCustodyBackendErrorParams`] defaulting to `SettledPostEffectFailure` on `RotateWrappingKey` with `PostEffectVerificationFailed`.
#[must_use]
pub fn build_post_custody_backend_error_params(
    overrides: PostCustodyBackendErrorParamsOverrides,
) -> PostCustodyBackendErrorParams {
    PostCustodyBackendErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        detail: overrides.detail.unwrap_or_else(|| {
            build_windows_dpapi_backend_detail(WindowsDpapiBackendDetailOverrides {
                failure_kind: Some(WindowsDpapiBackendFailureKind::PostEffectVerificationFailed),
                ..WindowsDpapiBackendDetailOverrides::default()
            })
        }),
    }
}

/// Builds a valid post-custody backend [`WindowsDpapiError`] via [`WindowsDpapiError::new_post_custody_backend`].
#[must_use]
pub fn build_post_custody_backend_windows_dpapi_error(
    overrides: PostCustodyBackendErrorParamsOverrides,
) -> WindowsDpapiError {
    WindowsDpapiError::new_post_custody_backend(build_post_custody_backend_error_params(overrides))
}

/// Optional field overrides for [`build_idempotency_store_error_params`] and [`build_post_custody_idempotency_store_windows_dpapi_error`].
#[derive(Default)]
pub struct IdempotencyStoreErrorParamsOverrides {
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement inner [`IdempotencyStoreError`].
    pub source: Option<IdempotencyStoreError>,
}

/// Builds valid [`IdempotencyStoreErrorParams`] defaulting to `StoreWrappingKey` with a pre-effect [`IdempotencyStoreError`].
#[must_use]
pub fn build_idempotency_store_error_params(
    overrides: IdempotencyStoreErrorParamsOverrides,
) -> IdempotencyStoreErrorParams {
    IdempotencyStoreErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        source: overrides.source.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                ..IdempotencyStoreErrorOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_from_idempotency_store_error_params`] and [`build_pre_effect_idempotency_store_windows_dpapi_error`].
#[derive(Default)]
pub struct FromIdempotencyStoreErrorParamsOverrides {
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement inner [`IdempotencyStoreError`].
    pub source: Option<IdempotencyStoreError>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`FromIdempotencyStoreErrorParams`] defaulting to `StoreWrappingKey`, a pre-effect [`IdempotencyStoreError`], and populated unconsumed wrappers.
#[must_use]
pub fn build_from_idempotency_store_error_params(
    overrides: FromIdempotencyStoreErrorParamsOverrides,
) -> FromIdempotencyStoreErrorParams {
    let source = overrides.source.unwrap_or_else(|| {
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            ..IdempotencyStoreErrorOverrides::default()
        })
    });
    let unconsumed_inputs = overrides.unconsumed_inputs.unwrap_or_else(|| {
        if source.disposition().permits_single_use_recovery() {
            build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )
        } else {
            CredentialStoreUnconsumedInputs::empty()
        }
    });
    FromIdempotencyStoreErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        source,
        unconsumed_inputs,
    }
}

/// Builds a valid pre-effect idempotency-store [`WindowsDpapiError`] preserving unconsumed wrappers when `source` is pre-effect.
#[must_use]
pub fn build_pre_effect_idempotency_store_windows_dpapi_error(
    overrides: FromIdempotencyStoreErrorParamsOverrides,
) -> WindowsDpapiError {
    let params = build_from_idempotency_store_error_params(overrides);
    let operation_kind = params.operation_kind;
    if params.source.disposition().permits_single_use_recovery() {
        match WindowsDpapiError::from_idempotency_store_error(params) {
            Ok(err) => err,
            Err(_) => WindowsDpapiError::new_idempotency_store(
                build_idempotency_store_error_params(IdempotencyStoreErrorParamsOverrides {
                    operation_kind: Some(operation_kind),
                    source: None,
                }),
            ),
        }
    } else {
        WindowsDpapiError::new_idempotency_store(IdempotencyStoreErrorParams {
            operation_kind,
            source: params.source,
        })
    }
}

/// Builds a valid post-custody idempotency-store [`WindowsDpapiError`] defaulting to `SettledPostEffectFailure` on `FinalizeWrappingKey`.
#[must_use]
pub fn build_post_custody_idempotency_store_windows_dpapi_error(
    overrides: IdempotencyStoreErrorParamsOverrides,
) -> WindowsDpapiError {
    let params = IdempotencyStoreErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::FinalizeWrappingKey),
        source: overrides.source.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                ..IdempotencyStoreErrorOverrides::default()
            })
        }),
    };
    WindowsDpapiError::new_idempotency_store(params)
}

/// Optional field overrides for [`build_windows_dpapi_error_constructor_params`] and [`build_windows_dpapi_error`].
#[derive(Default)]
pub struct WindowsDpapiErrorConstructorParamsOverrides {
    /// Optional replacement credential-store disposition.
    pub disposition: Option<CredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement boundary cause input.
    pub cause: Option<WindowsDpapiCauseInput>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`WindowsDpapiErrorConstructorParams`] aligning unspecified `disposition` with any overridden `IdempotencyStore` cause.
#[must_use]
pub fn build_windows_dpapi_error_constructor_params(
    overrides: WindowsDpapiErrorConstructorParamsOverrides,
) -> WindowsDpapiErrorConstructorParams {
    let cause = overrides.cause.unwrap_or_else(|| {
        WindowsDpapiCauseInput::DpapiBackend(build_windows_dpapi_backend_detail(
            WindowsDpapiBackendDetailOverrides::default(),
        ))
    });
    let disposition = overrides.disposition.unwrap_or_else(|| match &cause {
        WindowsDpapiCauseInput::DpapiBackend(_) => CredentialStoreDisposition::PreEffectFailure,
        WindowsDpapiCauseInput::IdempotencyStore(source) => {
            map_idempotency_disposition(source.disposition())
        }
    });
    WindowsDpapiErrorConstructorParams {
        disposition,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        cause,
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(CredentialStoreUnconsumedInputs::empty),
    }
}

/// Builds a valid [`WindowsDpapiError`] from [`WindowsDpapiErrorConstructorParamsOverrides`] without panicking.
#[must_use]
pub fn build_windows_dpapi_error(
    overrides: WindowsDpapiErrorConstructorParamsOverrides,
) -> WindowsDpapiError {
    let params = build_windows_dpapi_error_constructor_params(overrides);
    let operation_kind = params.operation_kind;
    match params.cause {
        WindowsDpapiCauseInput::DpapiBackend(detail) => match params.disposition.into_narrowing() {
            CredentialStoreDispositionNarrowing::PreEffect(disposition) => {
                WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                    disposition,
                    operation_kind,
                    detail,
                    unconsumed_inputs: params.unconsumed_inputs,
                })
            }
            CredentialStoreDispositionNarrowing::PostCustody(disposition) => {
                WindowsDpapiError::new_post_custody_backend(PostCustodyBackendErrorParams {
                    disposition,
                    operation_kind,
                    detail,
                })
            }
        },
        WindowsDpapiCauseInput::IdempotencyStore(source) => {
            if source.disposition().permits_single_use_recovery() {
                match WindowsDpapiError::from_idempotency_store_error(
                    FromIdempotencyStoreErrorParams {
                        operation_kind,
                        source,
                        unconsumed_inputs: params.unconsumed_inputs,
                    },
                ) {
                    Ok(err) => err,
                    Err(_) => WindowsDpapiError::new_idempotency_store(
                        build_idempotency_store_error_params(
                            IdempotencyStoreErrorParamsOverrides {
                                operation_kind: Some(operation_kind),
                                source: None,
                            },
                        ),
                    ),
                }
            } else {
                WindowsDpapiError::new_idempotency_store(IdempotencyStoreErrorParams {
                    operation_kind,
                    source,
                })
            }
        }
    }
}

/// Optional field overrides for [`build_windows_dpapi_error_split`].
#[derive(Default)]
pub struct WindowsDpapiErrorSplitOverrides {
    /// Optional replacement [`WindowsDpapiError`] with empty unconsumed inputs.
    pub error_without_inputs: Option<WindowsDpapiError>,
    /// Optional replacement detached [`CredentialStoreUnconsumedInputs`].
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds a valid [`WindowsDpapiErrorSplit`] defaulting to a pre-effect backend error with empty inputs and populated detached unconsumed wrappers.
#[must_use]
pub fn build_windows_dpapi_error_split(
    overrides: WindowsDpapiErrorSplitOverrides,
) -> WindowsDpapiErrorSplit {
    WindowsDpapiErrorSplit {
        error_without_inputs: overrides.error_without_inputs.unwrap_or_else(|| {
            build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                ..PreEffectBackendErrorParamsOverrides::default()
            })
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )
        }),
    }
}
