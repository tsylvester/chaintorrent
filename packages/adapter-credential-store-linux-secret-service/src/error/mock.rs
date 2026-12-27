//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`] owned structs, constructor-parameter structs, and every [`LinuxSecretServiceError`] arm.

use boundary_wrappers::idempotency_primitives::{FencingToken, build_fencing_token};
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotId, build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
    build_credential_store_unconsumed_inputs,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorConstructorParamsOverrides, build_idempotency_store_error,
};

use super::interface::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceBackendFailureKind,
    LinuxSecretServiceCauseInput, LinuxSecretServiceError,
    LinuxSecretServiceErrorConstructorParams, LinuxSecretServicePreEffectCause,
    PostCustodyBackendFailureParams, PostCustodyInnerIdempotencyParams,
    PreEffectBackendFailureParams, PreEffectCauseErrorParams, PreEffectInnerIdempotencyParams,
};

/// Optional field overrides for [`build_linux_secret_service_backend_failure_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxSecretServiceBackendFailureDetailOverrides {
    /// Optional replacement [`LinuxSecretServiceBackendFailureKind`].
    pub failure_kind: Option<LinuxSecretServiceBackendFailureKind>,
    /// Optional explicit `Option<WrappingKeySlotId>`.
    pub slot_id: Option<Option<WrappingKeySlotId>>,
    /// Optional explicit `Option<FencingToken>`.
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds a valid [`LinuxSecretServiceBackendFailureDetail`] defaulting to `CollectionLocked` with a built slot identifier and fencing token.
#[must_use]
pub fn build_linux_secret_service_backend_failure_detail(
    overrides: LinuxSecretServiceBackendFailureDetailOverrides,
) -> LinuxSecretServiceBackendFailureDetail {
    LinuxSecretServiceBackendFailureDetail {
        failure_kind: overrides
            .failure_kind
            .unwrap_or(LinuxSecretServiceBackendFailureKind::CollectionLocked),
        slot_id: overrides
            .slot_id
            .unwrap_or_else(|| Some(build_wrapping_key_slot_id(Default::default()))),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| Some(build_fencing_token(Default::default()))),
    }
}

/// Optional field overrides for [`build_pre_effect_cause_error_params`] and [`build_pre_effect_cause_linux_secret_service_error`].
#[derive(Default)]
pub struct PreEffectCauseErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement pre-effect adapter refusal cause.
    pub cause: Option<LinuxSecretServicePreEffectCause>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`PreEffectCauseErrorParams`] defaulting to `ValueRefusal` on `StoreWrappingKey` with `HolderPrincipalUnauthorized`.
#[must_use]
pub fn build_pre_effect_cause_error_params(
    overrides: PreEffectCauseErrorParamsOverrides,
) -> PreEffectCauseErrorParams {
    PreEffectCauseErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectCredentialStoreDisposition::ValueRefusal),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        cause: overrides
            .cause
            .unwrap_or(LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_credential_store_unconsumed_inputs(Default::default())),
    }
}

/// Builds a valid pre-effect cause [`LinuxSecretServiceError`] via [`LinuxSecretServiceError::new_pre_effect_cause`].
#[must_use]
pub fn build_pre_effect_cause_linux_secret_service_error(
    overrides: PreEffectCauseErrorParamsOverrides,
) -> LinuxSecretServiceError {
    LinuxSecretServiceError::new_pre_effect_cause(build_pre_effect_cause_error_params(overrides))
}

/// Optional field overrides for [`build_pre_effect_backend_failure_params`] and [`build_pre_effect_backend_failure_linux_secret_service_error`].
#[derive(Default)]
pub struct PreEffectBackendFailureParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement backend failure detail.
    pub detail: Option<LinuxSecretServiceBackendFailureDetail>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`PreEffectBackendFailureParams`] defaulting to `PreEffectFailure` on `StoreWrappingKey`.
#[must_use]
pub fn build_pre_effect_backend_failure_params(
    overrides: PreEffectBackendFailureParamsOverrides,
) -> PreEffectBackendFailureParams {
    PreEffectBackendFailureParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectCredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        detail: overrides.detail.unwrap_or_else(|| {
            build_linux_secret_service_backend_failure_detail(Default::default())
        }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_credential_store_unconsumed_inputs(Default::default())),
    }
}

/// Builds a valid pre-effect backend-failure [`LinuxSecretServiceError`] via [`LinuxSecretServiceError::new_pre_effect_backend_failure`].
#[must_use]
pub fn build_pre_effect_backend_failure_linux_secret_service_error(
    overrides: PreEffectBackendFailureParamsOverrides,
) -> LinuxSecretServiceError {
    LinuxSecretServiceError::new_pre_effect_backend_failure(
        build_pre_effect_backend_failure_params(overrides),
    )
}

/// Optional field overrides for [`build_post_custody_backend_failure_params`] and [`build_post_custody_backend_failure_linux_secret_service_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostCustodyBackendFailureParamsOverrides {
    /// Optional replacement narrowed post-custody disposition.
    pub disposition: Option<PostCustodyCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement backend failure detail.
    pub detail: Option<LinuxSecretServiceBackendFailureDetail>,
}

/// Builds valid [`PostCustodyBackendFailureParams`] defaulting to `SettledPostEffectFailure` on `RotateWrappingKey`.
#[must_use]
pub fn build_post_custody_backend_failure_params(
    overrides: PostCustodyBackendFailureParamsOverrides,
) -> PostCustodyBackendFailureParams {
    PostCustodyBackendFailureParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        detail: overrides.detail.unwrap_or_else(|| {
            build_linux_secret_service_backend_failure_detail(Default::default())
        }),
    }
}

/// Builds a valid post-custody backend-failure [`LinuxSecretServiceError`] via [`LinuxSecretServiceError::new_post_custody_backend_failure`].
#[must_use]
pub fn build_post_custody_backend_failure_linux_secret_service_error(
    overrides: PostCustodyBackendFailureParamsOverrides,
) -> LinuxSecretServiceError {
    LinuxSecretServiceError::new_post_custody_backend_failure(
        build_post_custody_backend_failure_params(overrides),
    )
}

/// Optional field overrides for [`build_pre_effect_inner_idempotency_params`] and [`build_pre_effect_inner_idempotency_linux_secret_service_error`].
#[derive(Default)]
pub struct PreEffectInnerIdempotencyParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement inner [`IdempotencyStoreError`].
    pub source: Option<IdempotencyStoreError>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`PreEffectInnerIdempotencyParams`] defaulting to `PreEffectFailure` on `StoreWrappingKey` with a pre-effect [`IdempotencyStoreError`].
#[must_use]
pub fn build_pre_effect_inner_idempotency_params(
    overrides: PreEffectInnerIdempotencyParamsOverrides,
) -> PreEffectInnerIdempotencyParams {
    PreEffectInnerIdempotencyParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectCredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        source: overrides.source.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                ..Default::default()
            })
        }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_credential_store_unconsumed_inputs(Default::default())),
    }
}

/// Builds a valid pre-effect inner-idempotency [`LinuxSecretServiceError`] via [`LinuxSecretServiceError::new_pre_effect_inner_idempotency`].
#[must_use]
pub fn build_pre_effect_inner_idempotency_linux_secret_service_error(
    overrides: PreEffectInnerIdempotencyParamsOverrides,
) -> LinuxSecretServiceError {
    LinuxSecretServiceError::new_pre_effect_inner_idempotency(
        build_pre_effect_inner_idempotency_params(overrides),
    )
}

/// Optional field overrides for [`build_post_custody_inner_idempotency_params`] and [`build_post_custody_inner_idempotency_linux_secret_service_error`].
#[derive(Default)]
pub struct PostCustodyInnerIdempotencyParamsOverrides {
    /// Optional replacement narrowed post-custody disposition.
    pub disposition: Option<PostCustodyCredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement inner [`IdempotencyStoreError`].
    pub source: Option<IdempotencyStoreError>,
}

/// Builds valid [`PostCustodyInnerIdempotencyParams`] defaulting to `AmbiguousInFlightFailure` on `FinalizeWrappingKey` with a post-custody [`IdempotencyStoreError`].
#[must_use]
pub fn build_post_custody_inner_idempotency_params(
    overrides: PostCustodyInnerIdempotencyParamsOverrides,
) -> PostCustodyInnerIdempotencyParams {
    PostCustodyInnerIdempotencyParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::FinalizeWrappingKey),
        source: overrides.source.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
                disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            })
        }),
    }
}

/// Builds a valid post-custody inner-idempotency [`LinuxSecretServiceError`] via [`LinuxSecretServiceError::new_post_custody_inner_idempotency`].
#[must_use]
pub fn build_post_custody_inner_idempotency_linux_secret_service_error(
    overrides: PostCustodyInnerIdempotencyParamsOverrides,
) -> LinuxSecretServiceError {
    LinuxSecretServiceError::new_post_custody_inner_idempotency(
        build_post_custody_inner_idempotency_params(overrides),
    )
}

/// Optional field overrides for [`build_linux_secret_service_error_constructor_params`].
#[derive(Default)]
pub struct LinuxSecretServiceErrorConstructorParamsOverrides {
    /// Optional replacement concrete-independent disposition.
    pub disposition: Option<CredentialStoreDisposition>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement boundary cause input.
    pub cause: Option<LinuxSecretServiceCauseInput>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`LinuxSecretServiceErrorConstructorParams`] defaulting to `PreEffectFailure` on `StoreWrappingKey` with a backend failure detail and empty unconsumed inputs.
#[must_use]
pub fn build_linux_secret_service_error_constructor_params(
    overrides: LinuxSecretServiceErrorConstructorParamsOverrides,
) -> LinuxSecretServiceErrorConstructorParams {
    LinuxSecretServiceErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        cause: overrides.cause.unwrap_or_else(|| {
            LinuxSecretServiceCauseInput::Backend(
                build_linux_secret_service_backend_failure_detail(Default::default()),
            )
        }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(CredentialStoreUnconsumedInputs::empty),
    }
}
