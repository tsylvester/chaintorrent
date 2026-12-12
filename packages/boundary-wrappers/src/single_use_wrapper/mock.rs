//! Reusable `test-support` builders for [`super`] owned types.

#![allow(clippy::expect_used)]

use crate::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use super::interface::{
    ReceiptInspectionParams, SingleUseCommitError, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParams, SingleUseWrapperError,
};

const DEFAULT_SECRET_BYTE_LENGTH: usize = 32;
const DEFAULT_SECRET_FORM_DESCRIPTOR: SecretFormDescriptor =
    SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: DEFAULT_SECRET_BYTE_LENGTH,
    };
const DEFAULT_SINGLE_USE_FORM_DESCRIPTOR: SingleUseFormDescriptor =
    SingleUseFormDescriptor::AssetScoped {
        secret_form: DEFAULT_SECRET_FORM_DESCRIPTOR,
    };
const DEFAULT_REFUSED_COMMIT_FORM_DESCRIPTOR: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: DEFAULT_SECRET_FORM_DESCRIPTOR,
    };

/// Optional field overrides for [`build_single_use_wrapper_constructor_params`] and [`build_single_use_wrapper`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseWrapperConstructorParamsOverrides {
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub form_descriptor: Option<SingleUseFormDescriptor>,
    /// Optional replacement [`SecretWrapper`] moved into single-use custody.
    pub secret: Option<SecretWrapper>,
}

/// Builds a valid [`SingleUseWrapperConstructorParams`] instance with documented defaults and field overrides.
pub fn build_single_use_wrapper_constructor_params(
    overrides: SingleUseWrapperConstructorParamsOverrides,
) -> SingleUseWrapperConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(DEFAULT_SINGLE_USE_FORM_DESCRIPTOR);
    let secret = overrides.secret.unwrap_or_else(|| {
        let declared = form_descriptor.declared_byte_length();
        let aligned_secret_form =
            if (MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH).contains(&declared) {
                form_descriptor.secret_form()
            } else {
                DEFAULT_SECRET_FORM_DESCRIPTOR
            };
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(aligned_secret_form),
            secret_bytes: None,
        })
    });
    SingleUseWrapperConstructorParams {
        form_descriptor,
        secret,
    }
}

/// Builds a valid real move-only [`SingleUseWrapper`] instance from [`build_single_use_wrapper_constructor_params`].
pub fn build_single_use_wrapper(
    overrides: SingleUseWrapperConstructorParamsOverrides,
) -> SingleUseWrapper {
    SingleUseWrapper::try_new(build_single_use_wrapper_constructor_params(overrides))
        .expect("built SingleUseWrapperConstructorParams carry matching secret form descriptors")
}

/// Optional field overrides for [`build_receipt_inspection_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReceiptInspectionParamsOverrides {
    /// Optional replacement [`SingleUseFormDescriptor`] required by receipt inspection.
    pub accepted_form: Option<SingleUseFormDescriptor>,
}

/// Builds a valid [`ReceiptInspectionParams`] instance aligned with [`build_single_use_wrapper`] defaults.
pub fn build_receipt_inspection_params(
    overrides: ReceiptInspectionParamsOverrides,
) -> ReceiptInspectionParams {
    ReceiptInspectionParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DEFAULT_SINGLE_USE_FORM_DESCRIPTOR),
    }
}

/// Optional field overrides for [`build_single_use_commit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseCommitParamsOverrides {
    /// Optional replacement [`SingleUseCommitMode`].
    pub mode: Option<SingleUseCommitMode>,
}

/// Builds a valid [`SingleUseCommitParams`] instance defaulting to [`SingleUseCommitMode::DurableStoreCustody`].
pub fn build_single_use_commit_params(
    overrides: SingleUseCommitParamsOverrides,
) -> SingleUseCommitParams {
    SingleUseCommitParams {
        mode: overrides
            .mode
            .unwrap_or(SingleUseCommitMode::DurableStoreCustody),
    }
}

/// Optional field overrides for [`build_single_use_commit_receipt`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseCommitReceiptOverrides {
    /// Optional replacement [`SingleUseFormDescriptor`] recorded on the consumption receipt.
    pub form_descriptor: Option<SingleUseFormDescriptor>,
    /// Optional replacement [`SingleUseCommitMode`] recorded on the consumption receipt.
    pub commit_mode: Option<SingleUseCommitMode>,
}

/// Builds a valid [`SingleUseCommitReceipt`] instance aligned with [`build_single_use_wrapper`] and [`build_single_use_commit_params`] defaults.
pub fn build_single_use_commit_receipt(
    overrides: SingleUseCommitReceiptOverrides,
) -> SingleUseCommitReceipt {
    SingleUseCommitReceipt {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(DEFAULT_SINGLE_USE_FORM_DESCRIPTOR),
        commit_mode: overrides
            .commit_mode
            .unwrap_or(SingleUseCommitMode::DurableStoreCustody),
    }
}

/// Optional field overrides for [`build_single_use_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseCommitErrorOverrides {
    /// Optional replacement [`SingleUseWrapperError`] refusal reason.
    pub reason: Option<SingleUseWrapperError>,
    /// Optional replacement unconsumed move-only [`SingleUseWrapper`].
    pub unconsumed: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`SingleUseCommitError`] instance pairing a pre-effect refusal reason with an unconsumed [`SingleUseWrapper`].
pub fn build_single_use_commit_error(
    overrides: SingleUseCommitErrorOverrides,
) -> SingleUseCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(DEFAULT_REFUSED_COMMIT_FORM_DESCRIPTOR),
            secret: None,
        })
    });
    let reason =
        overrides
            .reason
            .unwrap_or(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: unconsumed.form_descriptor().scope(),
            });
    SingleUseCommitError { reason, unconsumed }
}
