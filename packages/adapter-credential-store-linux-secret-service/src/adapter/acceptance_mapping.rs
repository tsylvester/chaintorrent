//! Mapping from pre-dispatch [`CredentialStoreCompositionRefusal`] to [`CredentialStoreError`] preserving unconsumed single-use inputs for [`super::port_impl`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use credential_store_port::acceptance::CredentialStoreCompositionRefusal;
use credential_store_port::declaration::CredentialStoreOperationKind;
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreReceiptFormMismatch, CredentialStoreUnconsumedInputs,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectRefusalErrorParams,
};

use crate::error::{
    LinuxSecretServiceError, LinuxSecretServicePreEffectCause, PreEffectCauseErrorParams,
};

pub(super) fn map_acceptance_refusal(
    operation_kind: CredentialStoreOperationKind,
    expected_single_use_form: Option<SingleUseFormDescriptor>,
    received_single_use_form: Option<SingleUseFormDescriptor>,
    refusal: CredentialStoreCompositionRefusal,
    unconsumed_inputs: CredentialStoreUnconsumedInputs,
) -> Box<CredentialStoreError> {
    match refusal {
        CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
            holder_principal_form,
            ..
        } => Box::new(CredentialStoreError::new_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                        received_form: holder_principal_form,
                    },
                },
                unconsumed_inputs,
            },
        )),
        CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
            received_form, ..
        } => Box::new(CredentialStoreError::new_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                        received_form,
                    },
                },
                unconsumed_inputs,
            },
        )),
        CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot { .. }
        | CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot { .. }
        | CredentialStoreCompositionRefusal::Declaration { .. }
        | CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch { .. } => Box::new(
            CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                        expected_form: expected_single_use_form,
                        received_form: received_single_use_form,
                    },
                },
                unconsumed_inputs,
            }),
        ),
        CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal { .. } => Box::new(
            LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                cause: LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized,
                unconsumed_inputs,
            })
            .into_credential_store_error(),
        ),
        CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
            expected_width, ..
        } => Box::new(
            LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                cause: LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                    width_class: Some(expected_width),
                },
                unconsumed_inputs,
            })
            .into_credential_store_error(),
        ),
        CredentialStoreCompositionRefusal::UnsupportedOperation { .. }
        | CredentialStoreCompositionRefusal::MissingRequiredSlotRelation { .. }
        | CredentialStoreCompositionRefusal::IncompatibleExecutionScope { .. }
        | CredentialStoreCompositionRefusal::MissingCompensableSagaWiring { .. }
        | CredentialStoreCompositionRefusal::UnadmittedCrashRepetition { .. } => Box::new(
            CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                unconsumed_inputs,
            }),
        ),
    }
}
