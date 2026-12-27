//! Consuming unconsumed-wrapper recovery, splitting, and [`CredentialStoreError`] conversion methods for [`super::LinuxSecretServiceError`].

use credential_store_port::error::{
    CredentialStoreDispositionNarrowing, CredentialStoreError, CredentialStoreUnconsumedInputs,
    PostCustodyMemberErrorParams, PreEffectMemberErrorParams,
};

use crate::declaration::MEMBER_IDENTIFIER;

use super::interface::{
    LinuxSecretServiceError, LinuxSecretServiceErrorSplit, LinuxSecretServiceErrorState,
    PostCustodyBackendFailureParams, PostCustodyInnerIdempotencyParams,
    PreEffectBackendFailureParams, PreEffectCauseErrorParams, PreEffectInnerIdempotencyParams,
};

impl LinuxSecretServiceError {
    /// Consumes `self` and moves out any pre-effect unconsumed wrappers, or returns [`CredentialStoreUnconsumedInputs::empty`] on post-custody arms.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        match *self.state {
            LinuxSecretServiceErrorState::PreEffectCause {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { .. } => {
                CredentialStoreUnconsumedInputs::empty()
            }
        }
    }

    /// Separates unconsumed wrappers from `self` by move without losing any inner [`idempotency_store_port::error::IdempotencyStoreError`].
    #[must_use]
    pub fn split_unconsumed_inputs(self) -> LinuxSecretServiceErrorSplit {
        match *self.state {
            LinuxSecretServiceErrorState::PreEffectCause {
                disposition,
                operation_kind,
                cause,
                unconsumed_inputs,
            } => LinuxSecretServiceErrorSplit {
                error_without_inputs: Self::new_pre_effect_cause(PreEffectCauseErrorParams {
                    disposition,
                    operation_kind,
                    cause,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }),
                unconsumed_inputs,
            },
            LinuxSecretServiceErrorState::PreEffectBackendFailure {
                disposition,
                operation_kind,
                detail,
                unconsumed_inputs,
            } => LinuxSecretServiceErrorSplit {
                error_without_inputs: Self::new_pre_effect_backend_failure(
                    PreEffectBackendFailureParams {
                        disposition,
                        operation_kind,
                        detail,
                        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                    },
                ),
                unconsumed_inputs,
            },
            LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                disposition,
                operation_kind,
                source,
                unconsumed_inputs,
            } => LinuxSecretServiceErrorSplit {
                error_without_inputs: Self::new_pre_effect_inner_idempotency(
                    PreEffectInnerIdempotencyParams {
                        disposition,
                        operation_kind,
                        source,
                        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                    },
                ),
                unconsumed_inputs,
            },
            LinuxSecretServiceErrorState::PostCustodyBackendFailure {
                disposition,
                operation_kind,
                detail,
            } => LinuxSecretServiceErrorSplit {
                error_without_inputs: Self::new_post_custody_backend_failure(
                    PostCustodyBackendFailureParams {
                        disposition,
                        operation_kind,
                        detail,
                    },
                ),
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            },
            LinuxSecretServiceErrorState::PostCustodyInnerIdempotency {
                disposition,
                operation_kind,
                source,
            } => LinuxSecretServiceErrorSplit {
                error_without_inputs: Self::new_post_custody_inner_idempotency(
                    PostCustodyInnerIdempotencyParams {
                        disposition,
                        operation_kind,
                        source,
                    },
                ),
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            },
        }
    }

    /// Converts `self` into a pointer-sized [`CredentialStoreError`] bound to [`MEMBER_IDENTIFIER`], hoisting pre-effect unconsumed wrappers by move.
    #[must_use]
    pub fn into_credential_store_error(self) -> CredentialStoreError {
        let operation_kind = self.operation_kind();
        match self.disposition().into_narrowing() {
            CredentialStoreDispositionNarrowing::PreEffect(pre_disposition) => {
                let LinuxSecretServiceErrorSplit {
                    error_without_inputs,
                    unconsumed_inputs,
                } = self.split_unconsumed_inputs();
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: pre_disposition,
                    operation_kind,
                    member_identifier: MEMBER_IDENTIFIER,
                    source: Box::new(error_without_inputs),
                    unconsumed_inputs,
                })
            }
            CredentialStoreDispositionNarrowing::PostCustody(post_disposition) => {
                CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                    disposition: post_disposition,
                    operation_kind,
                    member_identifier: MEMBER_IDENTIFIER,
                    source: Box::new(self),
                })
            }
        }
    }
}
