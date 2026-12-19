//! Reusable `test-support` builders for [`super`] request structs, port parameters, invocation payloads, and output structs.

use boundary_wrappers::idempotency_primitives::{StageIdempotencyKey, build_stage_idempotency_key};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};

use crate::declaration::{
    AtRestAssociatedDataContext, AtRestCipherOperation, AtRestCipherPlanParams,
    AtRestCipherPlanParamsOverrides, AtRestCipherSuiteIdentifier,
    AtRestCiphertextConstructorParamsOverrides, AtRestCiphertextFormDescriptor,
    AtRestCiphertextProduct, AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestCustodySubject, AtRestCustodySubjectOverrides,
    AtRestEraseInputSlotsOverrides, AtRestErasureReason,
    AtRestErasureReceiptConstructorParamsOverrides, AtRestErasureReceiptProduct,
    AtRestInputSlotForms, AtRestOpenInputSlotsOverrides, AtRestSealInputSlotsOverrides,
    DeviceCustodyRole, build_at_rest_associated_data_context, build_at_rest_cipher_plan_params,
    build_at_rest_ciphertext_product, build_at_rest_custody_subject,
    build_at_rest_erase_input_slots, build_at_rest_erasure_receipt_product,
    build_at_rest_open_input_slots, build_at_rest_seal_input_slots,
};

use super::interface::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestCipherPortParams,
    AtRestEraseInput, AtRestEraseOutput, AtRestOpenInput, AtRestOpenOutput, AtRestSealInput,
    AtRestSealOutput,
};

const fn default_context_form_for_plan(
    plan: AtRestCipherPlanParams,
) -> AtRestContextFormDescriptor {
    match plan.purpose {
        AtRestCustodyPurpose::HolderKeyring => match plan.device_role {
            Some(DeviceCustodyRole::Reader) => AtRestContextFormDescriptor::HolderKeyringReaderEvm,
            Some(DeviceCustodyRole::Root) | None => {
                AtRestContextFormDescriptor::HolderKeyringRootEvm
            }
        },
        AtRestCustodyPurpose::InFlightLease => AtRestContextFormDescriptor::InFlightLeaseEvm,
        AtRestCustodyPurpose::SettledOutcomeSlot => {
            AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm
        }
        AtRestCustodyPurpose::PairwiseReaderSync => {
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm
        }
    }
}

fn build_session_key_from_form(form: Option<SecretFormDescriptor>) -> Option<SecretWrapper> {
    form.map(|secret_form| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: None,
        })
    })
}

fn build_aligned_ciphertext_for_context(
    suite: AtRestCipherSuiteIdentifier,
    context_form: AtRestContextFormDescriptor,
) -> AtRestCiphertextProduct {
    let seal_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(context_form),
        ..Default::default()
    });
    let resolved_form =
        AtRestCiphertextFormDescriptor::resolve(suite, context_form, seal_slots.plaintext_form)
            .ok();
    build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides {
        form_descriptor: resolved_form,
        view: None,
    })
}

/// Optional field overrides for [`build_at_rest_seal_input`].
#[derive(Default)]
pub struct AtRestSealInputOverrides {
    /// Optional replacement `subject`.
    pub subject: Option<AtRestCustodySubject>,
    /// Optional replacement `context`.
    pub context: Option<AtRestAssociatedDataContext>,
    /// Optional replacement `pairwise_session_key`.
    pub pairwise_session_key: Option<Option<SecretWrapper>>,
}

/// Builds a valid move-only [`AtRestSealInput`] with `subject` and `pairwise_session_key` aligned to `context`.
#[must_use]
pub fn build_at_rest_seal_input(overrides: AtRestSealInputOverrides) -> AtRestSealInput {
    let context = overrides.context.unwrap_or_else(|| {
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides::default())
    });
    let seal_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(context.form_descriptor()),
        ..Default::default()
    });
    let subject = overrides.subject.unwrap_or_else(|| {
        build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
            subject: None,
            plaintext_form: Some(seal_slots.plaintext_form),
        })
    });
    let pairwise_session_key = overrides
        .pairwise_session_key
        .unwrap_or_else(|| build_session_key_from_form(seal_slots.pairwise_session_key_form));
    AtRestSealInput {
        subject,
        context,
        pairwise_session_key,
    }
}

/// Optional field overrides for [`build_at_rest_open_input`].
#[derive(Clone, Default)]
pub struct AtRestOpenInputOverrides {
    /// Optional replacement `ciphertext`.
    pub ciphertext: Option<AtRestCiphertextProduct>,
    /// Optional replacement `context`.
    pub context: Option<AtRestAssociatedDataContext>,
    /// Optional replacement `pairwise_session_key`.
    pub pairwise_session_key: Option<Option<SecretWrapper>>,
}

/// Builds a valid [`AtRestOpenInput`] with `ciphertext`, `context`, and `pairwise_session_key` aligned by form descriptor.
#[must_use]
pub fn build_at_rest_open_input(overrides: AtRestOpenInputOverrides) -> AtRestOpenInput {
    let target_context_form = match (overrides.context.as_ref(), overrides.ciphertext.as_ref()) {
        (Some(ctx), Some(_) | None) => ctx.form_descriptor(),
        (None, Some(ct)) => ct.form_descriptor().context_form(),
        (None, None) => AtRestContextFormDescriptor::HolderKeyringRootEvm,
    };
    let context = overrides.context.unwrap_or_else(|| {
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(target_context_form),
            view: None,
        })
    });
    let ciphertext = overrides.ciphertext.unwrap_or_else(|| {
        build_aligned_ciphertext_for_context(
            AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            context.form_descriptor(),
        )
    });
    let open_slots = build_at_rest_open_input_slots(AtRestOpenInputSlotsOverrides {
        ciphertext_form: Some(ciphertext.form_descriptor()),
        context_form: Some(context.form_descriptor()),
        pairwise_session_key_form: None,
    });
    let pairwise_session_key = overrides
        .pairwise_session_key
        .unwrap_or_else(|| build_session_key_from_form(open_slots.pairwise_session_key_form));
    AtRestOpenInput {
        ciphertext,
        context,
        pairwise_session_key,
    }
}

/// Optional field overrides for [`build_at_rest_erase_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestEraseInputOverrides {
    /// Optional replacement `ciphertext`.
    pub ciphertext: Option<AtRestCiphertextProduct>,
    /// Optional replacement `context`.
    pub context: Option<AtRestAssociatedDataContext>,
    /// Optional replacement `erasure_reason`.
    pub erasure_reason: Option<AtRestErasureReason>,
}

/// Builds a valid [`AtRestEraseInput`] with aligned `ciphertext`, `context`, and purpose-admitted `erasure_reason`.
#[must_use]
pub fn build_at_rest_erase_input(overrides: AtRestEraseInputOverrides) -> AtRestEraseInput {
    let target_context_form = match (overrides.context.as_ref(), overrides.ciphertext.as_ref()) {
        (Some(ctx), Some(_) | None) => ctx.form_descriptor(),
        (None, Some(ct)) => ct.form_descriptor().context_form(),
        (None, None) => AtRestContextFormDescriptor::HolderKeyringRootEvm,
    };
    let context = overrides.context.unwrap_or_else(|| {
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(target_context_form),
            view: None,
        })
    });
    let ciphertext = overrides.ciphertext.unwrap_or_else(|| {
        build_aligned_ciphertext_for_context(
            AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            context.form_descriptor(),
        )
    });
    let erase_slots = build_at_rest_erase_input_slots(AtRestEraseInputSlotsOverrides {
        ciphertext_form: Some(ciphertext.form_descriptor()),
        context_form: Some(context.form_descriptor()),
        erasure_reason: None,
    });
    AtRestEraseInput {
        ciphertext,
        context,
        erasure_reason: overrides
            .erasure_reason
            .unwrap_or(erase_slots.erasure_reason),
    }
}

fn default_plan_params_for_slots(slots: AtRestInputSlotForms) -> AtRestCipherPlanParams {
    let (operation, context_form, suite) = match slots {
        AtRestInputSlotForms::Seal(s) => (
            AtRestCipherOperation::Seal,
            s.context_form,
            AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        ),
        AtRestInputSlotForms::Open(s) => (
            AtRestCipherOperation::Open,
            s.context_form,
            s.ciphertext_form.suite(),
        ),
        AtRestInputSlotForms::Erase(s) => (
            AtRestCipherOperation::Erase,
            s.context_form,
            s.ciphertext_form.suite(),
        ),
    };
    let purpose = context_form.purpose();
    let device_role = match purpose {
        AtRestCustodyPurpose::HolderKeyring => context_form.device_role(),
        AtRestCustodyPurpose::PairwiseReaderSync => Some(DeviceCustodyRole::Reader),
        AtRestCustodyPurpose::InFlightLease | AtRestCustodyPurpose::SettledOutcomeSlot => None,
    };
    build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(operation),
        purpose: Some(purpose),
        suite: Some(suite),
        key_binding_mode: Some(context_form.key_binding_mode()),
        device_role: Some(device_role),
    })
}

fn default_slots_for_plan_params(plan_params: AtRestCipherPlanParams) -> AtRestInputSlotForms {
    let context_form = default_context_form_for_plan(plan_params);
    match plan_params.operation {
        AtRestCipherOperation::Seal => AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
            AtRestSealInputSlotsOverrides {
                context_form: Some(context_form),
                ..Default::default()
            },
        )),
        AtRestCipherOperation::Open => {
            let ciphertext_form =
                build_aligned_ciphertext_for_context(plan_params.suite, context_form)
                    .form_descriptor();
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(ciphertext_form),
                    context_form: Some(context_form),
                    pairwise_session_key_form: None,
                },
            ))
        }
        AtRestCipherOperation::Erase => {
            let ciphertext_form =
                build_aligned_ciphertext_for_context(plan_params.suite, context_form)
                    .form_descriptor();
            AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(
                AtRestEraseInputSlotsOverrides {
                    ciphertext_form: Some(ciphertext_form),
                    context_form: Some(context_form),
                    erasure_reason: None,
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_at_rest_cipher_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtRestCipherPortParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<AtRestCipherPlanParams>,
    /// Optional replacement `expected_input_slots`.
    pub expected_input_slots: Option<AtRestInputSlotForms>,
}

/// Builds a valid [`AtRestCipherPortParams`] with `plan_params` and `expected_input_slots` aligned by operation and purpose.
#[must_use]
pub fn build_at_rest_cipher_port_params(
    overrides: AtRestCipherPortParamsOverrides,
) -> AtRestCipherPortParams {
    match (overrides.plan_params, overrides.expected_input_slots) {
        (Some(plan_params), Some(expected_input_slots)) => AtRestCipherPortParams {
            plan_params,
            expected_input_slots,
        },
        (Some(plan_params), None) => AtRestCipherPortParams {
            plan_params,
            expected_input_slots: default_slots_for_plan_params(plan_params),
        },
        (None, Some(expected_input_slots)) => AtRestCipherPortParams {
            plan_params: default_plan_params_for_slots(expected_input_slots),
            expected_input_slots,
        },
        (None, None) => {
            let plan_params =
                build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides::default());
            AtRestCipherPortParams {
                plan_params,
                expected_input_slots: default_slots_for_plan_params(plan_params),
            }
        }
    }
}

const DEFAULT_CALL_STARTED_AT_UNIX_MILLIS: u64 = 1_700_000_000_500;
const DEFAULT_COMPLETED_AT_UNIX_MILLIS: u64 = 1_700_000_001_000;

/// Optional field overrides for [`build_at_rest_cipher_payload`].
#[derive(Default)]
pub struct AtRestCipherPayloadOverrides {
    /// Optional replacement `idempotency_key`.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `clock-port`-issued call start Unix timestamp in milliseconds.
    pub call_started_at_unix_millis: Option<u64>,
    /// Optional replacement `envelope`.
    pub envelope: Option<AtRestCipherInvocationEnvelope>,
}

/// Builds a valid move-only [`AtRestCipherPayload`] defaulting to a `Fresh(Seal(...))` invocation envelope and valid nonzero timestamp.
#[must_use]
pub fn build_at_rest_cipher_payload(
    overrides: AtRestCipherPayloadOverrides,
) -> AtRestCipherPayload {
    AtRestCipherPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
        call_started_at_unix_millis: overrides
            .call_started_at_unix_millis
            .unwrap_or(DEFAULT_CALL_STARTED_AT_UNIX_MILLIS),
        envelope: overrides.envelope.unwrap_or_else(|| {
            AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                build_at_rest_seal_input(AtRestSealInputOverrides::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_at_rest_seal_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestSealOutputOverrides {
    /// Optional replacement `ciphertext`.
    pub ciphertext: Option<AtRestCiphertextProduct>,
    /// Optional replacement `single_use_commit_receipt`.
    pub single_use_commit_receipt: Option<Option<SingleUseCommitReceipt>>,
    /// Optional replacement `clock-port`-issued completion Unix timestamp in milliseconds.
    pub completed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`AtRestSealOutput`] with `single_use_commit_receipt` aligned to `ciphertext`'s plaintext multiplicity and valid nonzero timestamp.
#[must_use]
pub fn build_at_rest_seal_output(overrides: AtRestSealOutputOverrides) -> AtRestSealOutput {
    let ciphertext = overrides.ciphertext.unwrap_or_else(|| {
        build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides::default())
    });
    let plaintext_form = ciphertext.form_descriptor().plaintext_form();
    let single_use_commit_receipt = overrides.single_use_commit_receipt.unwrap_or_else(|| {
        if !plaintext_form.is_single_use() {
            return None;
        }
        let committed = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
            subject: None,
            plaintext_form: Some(plaintext_form),
        })
        .commit_after_seal(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .ok()
        .flatten();
        Some(committed.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: None,
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            })
        }))
    });
    AtRestSealOutput {
        ciphertext,
        single_use_commit_receipt,
        completed_at_unix_millis: overrides
            .completed_at_unix_millis
            .unwrap_or(DEFAULT_COMPLETED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_at_rest_open_output`].
#[derive(Default)]
pub struct AtRestOpenOutputOverrides {
    /// Optional replacement `subject`.
    pub subject: Option<AtRestCustodySubject>,
    /// Optional replacement `clock-port`-issued completion Unix timestamp in milliseconds.
    pub completed_at_unix_millis: Option<u64>,
}

/// Builds a valid move-only [`AtRestOpenOutput`] wrapping a reconstructed [`AtRestCustodySubject`] and valid nonzero timestamp.
#[must_use]
pub fn build_at_rest_open_output(overrides: AtRestOpenOutputOverrides) -> AtRestOpenOutput {
    AtRestOpenOutput {
        subject: overrides.subject.unwrap_or_else(|| {
            build_at_rest_custody_subject(AtRestCustodySubjectOverrides::default())
        }),
        completed_at_unix_millis: overrides
            .completed_at_unix_millis
            .unwrap_or(DEFAULT_COMPLETED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_at_rest_erase_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestEraseOutputOverrides {
    /// Optional replacement `erasure_receipt`.
    pub erasure_receipt: Option<AtRestErasureReceiptProduct>,
    /// Optional replacement `clock-port`-issued completion Unix timestamp in milliseconds.
    pub completed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`AtRestEraseOutput`] confirming deterministic material zeroization and valid nonzero timestamp.
#[must_use]
pub fn build_at_rest_erase_output(overrides: AtRestEraseOutputOverrides) -> AtRestEraseOutput {
    AtRestEraseOutput {
        erasure_receipt: overrides.erasure_receipt.unwrap_or_else(|| {
            build_at_rest_erasure_receipt_product(
                AtRestErasureReceiptConstructorParamsOverrides::default(),
            )
        }),
        completed_at_unix_millis: overrides
            .completed_at_unix_millis
            .unwrap_or(DEFAULT_COMPLETED_AT_UNIX_MILLIS),
    }
}
