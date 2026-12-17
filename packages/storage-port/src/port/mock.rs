//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super`] port call parameters, move-only
//! transaction invocation inputs, parts, refusal error, fresh inputs, envelopes, execution payloads, and boundary outputs.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};

use crate::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StoragePlanParams,
    StoragePlanParamsConstructorParamsOverrides,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestProduct,
    StorageTransactionResponseConstructorParamsOverrides, build_storage_plan_params,
    build_storage_transaction_request_product, build_storage_transaction_response_product,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, MAX_UNCONSUMED_SINGLE_USE_INPUTS, StorageSingleUseInput,
    StorageUnconsumedInputs, build_checkpoint_ticket_single_use_input,
};

use super::interface::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload, StoragePortParams,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsConstructorParams,
    StorageTransactionInvocationInputsError, StorageTransactionInvocationInputsParts,
};

/// Optional field overrides for [`build_storage_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortParamsOverrides {
    /// Optional replacement [`StoragePlanParams`].
    pub plan_params: Option<StoragePlanParams>,
}

/// Builds a valid [`StoragePortParams`] defaulting `plan_params` via [`build_storage_plan_params`].
#[must_use]
pub fn build_storage_port_params(overrides: StoragePortParamsOverrides) -> StoragePortParams {
    StoragePortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_storage_transaction_invocation_inputs_constructor_params`] and
/// [`build_storage_transaction_invocation_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageTransactionInvocationInputsConstructorParamsOverrides {
    /// Optional replacement [`StorageTransactionRequestProduct`].
    pub request: Option<StorageTransactionRequestProduct>,
    /// Optional replacement `attached_single_use_inputs`.
    pub attached_single_use_inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a valid [`StorageTransactionInvocationInputsConstructorParams`] defaulting `request` via
/// [`build_storage_transaction_request_product`] and `attached_single_use_inputs` to `Vec::new()`.
#[must_use]
pub fn build_storage_transaction_invocation_inputs_constructor_params(
    overrides: StorageTransactionInvocationInputsConstructorParamsOverrides,
) -> StorageTransactionInvocationInputsConstructorParams {
    StorageTransactionInvocationInputsConstructorParams {
        request: overrides.request.unwrap_or_else(|| {
            build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides::default(),
            )
        }),
        attached_single_use_inputs: overrides.attached_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a valid [`StorageTransactionInvocationInputs`] via [`StorageTransactionInvocationInputs::try_new`].
#[must_use]
pub fn build_storage_transaction_invocation_inputs(
    overrides: StorageTransactionInvocationInputsConstructorParamsOverrides,
) -> StorageTransactionInvocationInputs {
    StorageTransactionInvocationInputs::try_new(
        build_storage_transaction_invocation_inputs_constructor_params(overrides),
    )
    .expect("built StorageTransactionInvocationInputsConstructorParams satisfy MAX_UNCONSUMED_SINGLE_USE_INPUTS bound")
}

/// Optional field overrides for [`build_storage_transaction_invocation_inputs_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageTransactionInvocationInputsPartsOverrides {
    /// Optional replacement [`StorageTransactionRequestProduct`].
    pub request: Option<StorageTransactionRequestProduct>,
    /// Optional replacement [`StorageUnconsumedInputs`].
    pub attached_single_use_inputs: Option<StorageUnconsumedInputs>,
}

/// Builds a valid [`StorageTransactionInvocationInputsParts`] defaulting `request` via
/// [`build_storage_transaction_request_product`] and `attached_single_use_inputs` via
/// [`StorageUnconsumedInputs::from_empty`].
#[must_use]
pub fn build_storage_transaction_invocation_inputs_parts(
    overrides: StorageTransactionInvocationInputsPartsOverrides,
) -> StorageTransactionInvocationInputsParts {
    StorageTransactionInvocationInputsParts {
        request: overrides.request.unwrap_or_else(|| {
            build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides::default(),
            )
        }),
        attached_single_use_inputs: overrides.attached_single_use_inputs.unwrap_or_else(|| {
            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)
        }),
    }
}

/// Optional field overrides for [`build_storage_transaction_invocation_inputs_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageTransactionInvocationInputsErrorOverrides {
    /// Optional replacement oversized `unconsumed_single_use_inputs` vector (extended past [`MAX_UNCONSUMED_SINGLE_USE_INPUTS`] if shorter).
    pub unconsumed_single_use_inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a real move-preserving [`StorageTransactionInvocationInputsError`] via [`StorageTransactionInvocationInputs::try_new`].
#[must_use]
pub fn build_storage_transaction_invocation_inputs_error(
    overrides: StorageTransactionInvocationInputsErrorOverrides,
) -> StorageTransactionInvocationInputsError {
    let mut items = overrides.unconsumed_single_use_inputs.unwrap_or_default();
    while items.len() <= MAX_UNCONSUMED_SINGLE_USE_INPUTS {
        items.push(build_checkpoint_ticket_single_use_input(
            SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
        ));
    }
    StorageTransactionInvocationInputs::try_new(
        StorageTransactionInvocationInputsConstructorParams {
            request: build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides::default(),
            ),
            attached_single_use_inputs: items,
        },
    )
    .expect_err("oversized attached_single_use_inputs exceeding MAX_UNCONSUMED_SINGLE_USE_INPUTS must return StorageTransactionInvocationInputsError")
}

/// Optional variant override for [`build_storage_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageInputOverrides {
    /// Optional replacement [`StorageInput`].
    pub input: Option<StorageInput>,
}

/// Builds a valid [`StorageInput`] defaulting to [`StorageInput::Transaction`] via [`build_storage_transaction_invocation_inputs`].
#[must_use]
pub fn build_storage_input(overrides: StorageInputOverrides) -> StorageInput {
    overrides.input.unwrap_or_else(|| {
        StorageInput::Transaction(build_storage_transaction_invocation_inputs(
            StorageTransactionInvocationInputsConstructorParamsOverrides::default(),
        ))
    })
}

/// Optional variant override for [`build_storage_invocation_envelope`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageInvocationEnvelopeOverrides {
    /// Optional replacement [`StorageInvocationEnvelope`].
    pub envelope: Option<StorageInvocationEnvelope>,
}

/// Builds a valid [`StorageInvocationEnvelope`] defaulting to [`StorageInvocationEnvelope::Fresh`] via [`build_storage_input`].
#[must_use]
pub fn build_storage_invocation_envelope(
    overrides: StorageInvocationEnvelopeOverrides,
) -> StorageInvocationEnvelope {
    overrides.envelope.unwrap_or_else(|| {
        StorageInvocationEnvelope::Fresh(build_storage_input(StorageInputOverrides::default()))
    })
}

/// Optional field overrides for [`build_storage_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StoragePayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `fencing_token` (`Some(None)` overrides to `None`; `Some(Some(token))` overrides to `Some`).
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `input_fingerprint` (`Some(None)` overrides to `None`; `Some(Some(fp))` overrides to `Some`).
    pub input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement [`StorageInvocationEnvelope`].
    pub envelope: Option<StorageInvocationEnvelope>,
}

/// Builds a valid [`StoragePayload`] composing [`build_stage_idempotency_key`], [`build_fencing_token`],
/// [`build_input_fingerprint`], and [`build_storage_invocation_envelope`].
#[must_use]
pub fn build_storage_payload(overrides: StoragePayloadOverrides) -> StoragePayload {
    StoragePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ))
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_storage_invocation_envelope(StorageInvocationEnvelopeOverrides::default())
        }),
    }
}

/// Optional variant override for [`build_storage_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageOutputOverrides {
    /// Optional replacement [`StorageOutput`].
    pub output: Option<StorageOutput>,
}

/// Builds a valid [`StorageOutput`] defaulting to [`StorageOutput::Transaction`] via [`build_storage_transaction_response_product`].
#[must_use]
pub fn build_storage_output(overrides: StorageOutputOverrides) -> StorageOutput {
    overrides.output.unwrap_or_else(|| {
        StorageOutput::Transaction(build_storage_transaction_response_product(
            StorageTransactionResponseConstructorParamsOverrides::default(),
        ))
    })
}
