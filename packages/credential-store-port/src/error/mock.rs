//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`] owned types, constructor parameters, and synthetic member error sources.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeyWidthClass,
};

use super::interface::{
    CredentialStoreCauseInput, CredentialStoreDisposition, CredentialStoreError,
    CredentialStoreErrorConstructorParams, CredentialStoreReceiptFormMismatch,
    CredentialStoreUnconsumedInputs, OpaqueCredentialStoreMemberError,
    PostCustodyCredentialStoreDisposition, PostCustodyMemberErrorParams,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectMemberErrorParams, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
    SettledCredentialStoreDisposition, SyntheticCredentialStoreMemberError,
};

const DEFAULT_SYNTHETIC_MEMBER_ERROR_LABEL: &str = "synthetic_credential_store_member_error";

/// Optional field overrides for [`build_credential_store_unconsumed_inputs`].
#[derive(Default)]
pub struct CredentialStoreUnconsumedInputsOverrides {
    /// Optional replacement `Option<SingleUseWrapper>` for the single-use wrapping-key input slot.
    pub single_use_wrapping_key: Option<Option<SingleUseWrapper>>,
    /// Optional replacement `Option<SecretWrapper>` for the secret-material slot.
    pub secret_material: Option<Option<SecretWrapper>>,
}

/// Builds a valid move-only [`CredentialStoreUnconsumedInputs`] carrying a 256-bit unscoped single-use wrapping key and 256-bit wrapping-key secret by default.
#[must_use]
pub fn build_credential_store_unconsumed_inputs(
    overrides: CredentialStoreUnconsumedInputsOverrides,
) -> CredentialStoreUnconsumedInputs {
    let single_use_wrapping_key = overrides.single_use_wrapping_key.unwrap_or_else(|| {
        Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
                material: None,
            },
        ))
    });
    let secret_material = overrides.secret_material.unwrap_or_else(|| {
        Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: None,
            },
        ))
    });
    CredentialStoreUnconsumedInputs {
        single_use_wrapping_key,
        secret_material,
    }
}

/// Optional field overrides for [`build_synthetic_credential_store_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SyntheticCredentialStoreMemberErrorOverrides {
    /// Optional replacement static non-secret label.
    pub label: Option<&'static str>,
}

/// Builds a deterministic vendor-free [`SyntheticCredentialStoreMemberError`] for opaque-source downcasting tests.
#[must_use]
pub fn build_synthetic_credential_store_member_error(
    overrides: SyntheticCredentialStoreMemberErrorOverrides,
) -> SyntheticCredentialStoreMemberError {
    SyntheticCredentialStoreMemberError {
        label: overrides
            .label
            .unwrap_or(DEFAULT_SYNTHETIC_MEMBER_ERROR_LABEL),
    }
}

/// Optional field overrides for [`build_pre_effect_member_error_params`] and [`build_pre_effect_member_credential_store_error`].
#[derive(Default)]
pub struct PreEffectMemberErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectCredentialStoreDisposition>,
    /// Optional replacement operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement adapter member identifier.
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement opaque adapter member error source.
    pub source: Option<OpaqueCredentialStoreMemberError>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`PreEffectMemberErrorParams`] defaulting to `PreEffectFailure` on `StoreWrappingKey` for `MacosKeychain`.
#[must_use]
pub fn build_pre_effect_member_error_params(
    overrides: PreEffectMemberErrorParamsOverrides,
) -> PreEffectMemberErrorParams {
    PreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectCredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_synthetic_credential_store_member_error(
                Default::default(),
            ))
        }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_credential_store_unconsumed_inputs(Default::default())),
    }
}

/// Builds a valid pre-effect member-source [`CredentialStoreError`] via [`CredentialStoreError::new_pre_effect_member_source`].
#[must_use]
pub fn build_pre_effect_member_credential_store_error(
    overrides: PreEffectMemberErrorParamsOverrides,
) -> CredentialStoreError {
    CredentialStoreError::new_pre_effect_member_source(build_pre_effect_member_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_post_custody_member_error_params`] and [`build_post_custody_member_credential_store_error`].
#[derive(Default)]
pub struct PostCustodyMemberErrorParamsOverrides {
    /// Optional replacement narrowed post-custody disposition.
    pub disposition: Option<PostCustodyCredentialStoreDisposition>,
    /// Optional replacement operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement adapter member identifier.
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement opaque adapter member error source.
    pub source: Option<OpaqueCredentialStoreMemberError>,
}

/// Builds valid [`PostCustodyMemberErrorParams`] defaulting to `SettledPostEffectFailure` on `RotateWrappingKey` for `MacosKeychain`.
#[must_use]
pub fn build_post_custody_member_error_params(
    overrides: PostCustodyMemberErrorParamsOverrides,
) -> PostCustodyMemberErrorParams {
    PostCustodyMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_synthetic_credential_store_member_error(
                Default::default(),
            ))
        }),
    }
}

/// Builds a valid post-custody member-source [`CredentialStoreError`] via [`CredentialStoreError::new_post_custody_member_source`].
#[must_use]
pub fn build_post_custody_member_credential_store_error(
    overrides: PostCustodyMemberErrorParamsOverrides,
) -> CredentialStoreError {
    CredentialStoreError::new_post_custody_member_source(build_post_custody_member_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_pre_effect_refusal_error_params`] and [`build_pre_effect_refusal_credential_store_error`].
#[derive(Default)]
pub struct PreEffectRefusalErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectCredentialStoreDisposition>,
    /// Optional replacement operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement pre-effect family-level refusal detail.
    pub detail: Option<PreEffectCredentialStoreRefusalDetail>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`PreEffectRefusalErrorParams`] defaulting to `ValueRefusal` on `StoreWrappingKey` with a holder-principal receipt mismatch.
#[must_use]
pub fn build_pre_effect_refusal_error_params(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> PreEffectRefusalErrorParams {
    PreEffectRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectCredentialStoreDisposition::ValueRefusal),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        detail: overrides.detail.unwrap_or(
            PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                },
            },
        ),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_credential_store_unconsumed_inputs(Default::default())),
    }
}

/// Builds a valid pre-effect refusal [`CredentialStoreError`] via [`CredentialStoreError::new_pre_effect_refusal`].
#[must_use]
pub fn build_pre_effect_refusal_credential_store_error(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> CredentialStoreError {
    CredentialStoreError::new_pre_effect_refusal(build_pre_effect_refusal_error_params(overrides))
}

/// Optional field overrides for [`build_replayed_failure_error_params`] and [`build_replayed_failure_credential_store_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayedFailureErrorParamsOverrides {
    /// Optional replacement settled disposition.
    pub disposition: Option<SettledCredentialStoreDisposition>,
    /// Optional replacement operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`ReplayedFailureErrorParams`] defaulting to `SettledPostEffectFailure` on `RotateWrappingKey`.
#[must_use]
pub fn build_replayed_failure_error_params(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> ReplayedFailureErrorParams {
    ReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(SettledCredentialStoreDisposition::SettledPostEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        outcome: overrides
            .outcome
            .unwrap_or_else(|| build_observed_settlement_outcome(Default::default())),
    }
}

/// Builds a valid replayed-failure [`CredentialStoreError`] via [`CredentialStoreError::new_replayed_failure`].
#[must_use]
pub fn build_replayed_failure_credential_store_error(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> CredentialStoreError {
    CredentialStoreError::new_replayed_failure(build_replayed_failure_error_params(overrides))
}

/// Optional field overrides for [`build_credential_store_error_constructor_params`] and [`build_credential_store_error`].
#[derive(Default)]
pub struct CredentialStoreErrorConstructorParamsOverrides {
    /// Optional replacement concrete-independent disposition.
    pub disposition: Option<CredentialStoreDisposition>,
    /// Optional replacement operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement boundary cause input.
    pub cause: Option<CredentialStoreCauseInput>,
    /// Optional replacement unconsumed wrapper bundle.
    pub unconsumed_inputs: Option<CredentialStoreUnconsumedInputs>,
}

/// Builds valid [`CredentialStoreErrorConstructorParams`] defaulting to `PreEffectFailure` `StoreWrappingKey` with a synthetic member error and empty unconsumed inputs.
#[must_use]
pub fn build_credential_store_error_constructor_params(
    overrides: CredentialStoreErrorConstructorParamsOverrides,
) -> CredentialStoreErrorConstructorParams {
    CredentialStoreErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CredentialStoreDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        cause: overrides
            .cause
            .unwrap_or_else(|| CredentialStoreCauseInput::MemberSource {
                member_identifier: CredentialStoreIdentifier::MacosKeychain,
                source: Box::new(build_synthetic_credential_store_member_error(
                    Default::default(),
                )),
            }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(CredentialStoreUnconsumedInputs::empty),
    }
}

/// Builds a validated [`CredentialStoreError`] via [`CredentialStoreError::try_new`].
#[must_use]
pub fn build_credential_store_error(
    overrides: CredentialStoreErrorConstructorParamsOverrides,
) -> CredentialStoreError {
    CredentialStoreError::try_new(build_credential_store_error_constructor_params(overrides))
        .expect("built CredentialStoreErrorConstructorParams satisfy CredentialStoreError::try_new invariants")
}
