//! Reusable `test-support` builders for [`super`] sample member errors, descriptor projections, constructor parameters, constructor refusals, split records, and [`super::AtRestCipherError`] instances.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestPlaintextFormDescriptor, AtRestRecoverableInput, AtRestRecoverableInputOverrides,
    build_at_rest_recoverable_input,
};

use super::interface::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherError,
    AtRestCipherErrorConstructorError, AtRestCipherErrorConstructorParams,
    AtRestCipherErrorNewParams, AtRestCipherErrorSplit, AtRestCipherErrorValidationReason,
    AtRestCipherTypedFailure, AtRestPreEffectDisposition, AtRestReceiptSlot,
    AtRestRecoverableInputDescriptors, OpaqueAtRestMemberSource, SampleAtRestMemberError,
};

/// Optional field overrides for [`build_sample_at_rest_member_error`] and [`build_opaque_at_rest_member_source`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleAtRestMemberErrorOverrides {
    /// Optional replacement `member_identifier`.
    pub member_identifier: Option<AtRestCipherIdentifier>,
    /// Optional replacement `operation`.
    pub operation: Option<AtRestCipherOperation>,
    /// Optional replacement `offending_slot`.
    pub offending_slot: Option<AtRestReceiptSlot>,
}

/// Builds a valid vendor-free [`SampleAtRestMemberError`] defaulting to `Aes256Gcm` `Seal` over `PlaintextSubject`.
#[must_use]
pub fn build_sample_at_rest_member_error(
    overrides: SampleAtRestMemberErrorOverrides,
) -> SampleAtRestMemberError {
    SampleAtRestMemberError {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(AtRestCipherIdentifier::Aes256Gcm),
        operation: overrides.operation.unwrap_or(AtRestCipherOperation::Seal),
        offending_slot: overrides
            .offending_slot
            .unwrap_or(AtRestReceiptSlot::PlaintextSubject),
    }
}

/// Boxes a valid [`SampleAtRestMemberError`] inside [`OpaqueAtRestMemberSource`] for reference-downcast testing.
#[must_use]
pub fn build_opaque_at_rest_member_source(
    overrides: SampleAtRestMemberErrorOverrides,
) -> OpaqueAtRestMemberSource {
    Box::new(build_sample_at_rest_member_error(overrides))
}

/// Optional field overrides for [`build_at_rest_recoverable_input_descriptors`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestRecoverableInputDescriptorsOverrides {
    /// Optional explicit closed 3-arm [`AtRestRecoverableInputDescriptors`] value.
    pub descriptors: Option<AtRestRecoverableInputDescriptors>,
    /// Optional replacement `subject_form`.
    pub subject_form: Option<AtRestPlaintextFormDescriptor>,
    /// Optional replacement `pairwise_session_key_form`.
    pub pairwise_session_key_form: Option<SecretFormDescriptor>,
}

/// Builds a valid 3-arm [`AtRestRecoverableInputDescriptors`] matching [`build_at_rest_recoverable_input`] defaults.
#[must_use]
pub fn build_at_rest_recoverable_input_descriptors(
    overrides: AtRestRecoverableInputDescriptorsOverrides,
) -> AtRestRecoverableInputDescriptors {
    if let Some(descriptors) = overrides.descriptors {
        return descriptors;
    }
    let default_subject_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
    };
    match (overrides.subject_form, overrides.pairwise_session_key_form) {
        (Some(subject_form), Some(pairwise_session_key_form)) => {
            AtRestRecoverableInputDescriptors::SubjectWithPairwise {
                subject_form,
                pairwise_session_key_form,
            }
        }
        (Some(subject_form), None) => {
            AtRestRecoverableInputDescriptors::CustodySubject(subject_form)
        }
        (None, Some(pairwise_session_key_form)) => {
            AtRestRecoverableInputDescriptors::PairwiseSessionKey(pairwise_session_key_form)
        }
        (None, None) => AtRestRecoverableInputDescriptors::CustodySubject(default_subject_form),
    }
}

/// Optional field overrides for [`build_at_rest_cipher_error_new_params`].
#[derive(Default)]
pub struct AtRestCipherErrorNewParamsOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<AtRestCipherOperation>,
    /// Optional replacement closed 5-arm `failure`.
    pub failure: Option<AtRestCipherTypedFailure>,
}

/// Builds valid [`AtRestCipherErrorNewParams`] defaulting to `ValueRefusal` `Seal` carrying a boxed [`SampleAtRestMemberError`].
#[must_use]
pub fn build_at_rest_cipher_error_new_params(
    overrides: AtRestCipherErrorNewParamsOverrides,
) -> AtRestCipherErrorNewParams {
    let operation = overrides.operation.unwrap_or(AtRestCipherOperation::Seal);
    let failure = overrides
        .failure
        .unwrap_or_else(|| AtRestCipherTypedFailure::PreEffectMember {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: build_opaque_at_rest_member_source(SampleAtRestMemberErrorOverrides {
                operation: Some(operation),
                ..Default::default()
            }),
            recoverable_input: None,
        });
    AtRestCipherErrorNewParams { operation, failure }
}

/// Optional field overrides for [`build_at_rest_cipher_error_constructor_params`] and [`build_at_rest_cipher_error`].
#[derive(Default)]
pub struct AtRestCipherErrorConstructorParamsOverrides {
    /// Optional replacement `disposition`.
    pub disposition: Option<AtRestCipherDisposition>,
    /// Optional replacement `operation`.
    pub operation: Option<AtRestCipherOperation>,
    /// Optional replacement `cause`.
    pub cause: Option<AtRestCipherCause>,
    /// Optional replacement `recoverable_input`.
    pub recoverable_input: Option<Option<AtRestRecoverableInput>>,
}

/// Builds a valid [`AtRestCipherErrorConstructorParams`] defaulting to `ValueRefusal` `Seal` carrying a boxed [`SampleAtRestMemberError`].
#[must_use]
pub fn build_at_rest_cipher_error_constructor_params(
    overrides: AtRestCipherErrorConstructorParamsOverrides,
) -> AtRestCipherErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(AtRestCipherDisposition::ValueRefusal);
    let operation = overrides.operation.unwrap_or(AtRestCipherOperation::Seal);
    let cause = overrides
        .cause
        .unwrap_or_else(|| AtRestCipherCause::MemberSource {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: build_opaque_at_rest_member_source(SampleAtRestMemberErrorOverrides {
                operation: Some(operation),
                ..Default::default()
            }),
        });
    let recoverable_input = overrides.recoverable_input.unwrap_or(None);
    AtRestCipherErrorConstructorParams {
        disposition,
        operation,
        cause,
        recoverable_input,
    }
}

/// Builds a valid [`AtRestCipherError`] instance through [`AtRestCipherError::try_new`].
#[must_use]
pub fn build_at_rest_cipher_error(
    overrides: AtRestCipherErrorConstructorParamsOverrides,
) -> AtRestCipherError {
    let params = build_at_rest_cipher_error_constructor_params(overrides);
    AtRestCipherError::try_new(params).expect(
        "build_at_rest_cipher_error overrides must satisfy AtRestCipherError::try_new invariants",
    )
}

/// Optional field overrides for [`build_at_rest_cipher_error_constructor_error`].
#[derive(Default)]
pub struct AtRestCipherErrorConstructorErrorOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<AtRestCipherErrorValidationReason>,
    /// Optional replacement non-nullable `unconsumed_input`.
    pub unconsumed_input: Option<AtRestRecoverableInput>,
}

/// Builds a valid move-only [`AtRestCipherErrorConstructorError`] preserving a non-nullable unconsumed [`AtRestRecoverableInput`].
#[must_use]
pub fn build_at_rest_cipher_error_constructor_error(
    overrides: AtRestCipherErrorConstructorErrorOverrides,
) -> AtRestCipherErrorConstructorError {
    let reason = overrides.reason.unwrap_or(
        AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition {
            disposition: AtRestCipherDisposition::SettledPostEffectFailure,
        },
    );
    let unconsumed_input = overrides.unconsumed_input.unwrap_or_else(|| {
        build_at_rest_recoverable_input(AtRestRecoverableInputOverrides::default())
    });
    AtRestCipherErrorConstructorError {
        reason,
        unconsumed_input: Box::new(unconsumed_input),
    }
}

/// Optional field overrides for [`build_at_rest_cipher_error_split`].
#[derive(Default)]
pub struct AtRestCipherErrorSplitOverrides {
    /// Optional replacement stripped `error`.
    pub error: Option<AtRestCipherError>,
    /// Optional replacement extracted `unconsumed_input`.
    pub unconsumed_input: Option<Option<AtRestRecoverableInput>>,
}

/// Builds a valid move-only [`AtRestCipherErrorSplit`] pairing a stripped [`AtRestCipherError`] with an unconsumed [`AtRestRecoverableInput`].
#[must_use]
pub fn build_at_rest_cipher_error_split(
    overrides: AtRestCipherErrorSplitOverrides,
) -> AtRestCipherErrorSplit {
    let error = overrides.error.unwrap_or_else(|| {
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default())
    });
    let unconsumed_input = overrides.unconsumed_input.unwrap_or_else(|| {
        Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides::default(),
        ))
    });
    AtRestCipherErrorSplit {
        error,
        unconsumed_input,
    }
}
