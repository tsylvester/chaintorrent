//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`] owned types and constructor parameters.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, OutputSlotCustodyMode,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{PrincipalId, build_principal_id};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOutputSlotForms,
    CredentialStoreStagePlanParams, DistinctWrappingKeySlotPair, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass, build_credential_store_output_slot_forms,
    build_credential_store_stage_plan_params, build_distinct_wrapping_key_slot_pair,
    build_wrapping_key_slot_id,
};

use super::interface::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInputParts,
    CredentialStoreInvocationEnvelope, CredentialStoreLeaseAuthority, CredentialStoreObservedSlot,
    CredentialStoreOutput, CredentialStoreOutputConstructorParams, CredentialStoreOutputParts,
    CredentialStorePortParams, CredentialStorePortPayload, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation,
    CredentialStoreSlotReceipt, CredentialStoreSlotReceiptConstructorParams,
    CredentialStoreSlotSubject, LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
    SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
    SlotTransitionOperationKind, SlotTransitionReceiptParams, VerifyOutputSlotFormsParams,
};

/// Optional field overrides for [`build_credential_store_input_params`] and [`build_credential_store_input`].
#[derive(Default)]
pub struct CredentialStoreInputParamsOverrides {
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement single-use wrapping key (`Some(None)` clears it).
    pub single_use_wrapping_key: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`CredentialStoreInputParams`] defaulting to an `EvmBytes20` principal and a 256-bit wrapping-key `SingleUseWrapper`.
#[must_use]
pub fn build_credential_store_input_params(
    overrides: CredentialStoreInputParamsOverrides,
) -> CredentialStoreInputParams {
    CredentialStoreInputParams {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        single_use_wrapping_key: overrides.single_use_wrapping_key.unwrap_or_else(|| {
            Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                    ),
                    material: None,
                },
            ))
        }),
    }
}

/// Builds a valid move-only [`CredentialStoreInput`] via [`CredentialStoreInput::new`].
#[must_use]
pub fn build_credential_store_input(
    overrides: CredentialStoreInputParamsOverrides,
) -> CredentialStoreInput {
    CredentialStoreInput::new(build_credential_store_input_params(overrides))
}

/// Optional field overrides for [`build_credential_store_input_parts`].
#[derive(Default)]
pub struct CredentialStoreInputPartsOverrides {
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement single-use wrapping key (`Some(None)` clears it).
    pub single_use_wrapping_key: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`CredentialStoreInputParts`] defaulting to an `EvmBytes20` principal and a 256-bit wrapping-key `SingleUseWrapper`.
#[must_use]
pub fn build_credential_store_input_parts(
    overrides: CredentialStoreInputPartsOverrides,
) -> CredentialStoreInputParts {
    CredentialStoreInputParts {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        single_use_wrapping_key: overrides.single_use_wrapping_key.unwrap_or_else(|| {
            Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                    ),
                    material: None,
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_credential_store_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStorePortParamsOverrides {
    /// Optional replacement admitted stage plan parameters.
    pub stage_plan_params: Option<CredentialStoreStagePlanParams>,
}

/// Builds valid [`CredentialStorePortParams`].
#[must_use]
pub fn build_credential_store_port_params(
    overrides: CredentialStorePortParamsOverrides,
) -> CredentialStorePortParams {
    CredentialStorePortParams {
        stage_plan_params: overrides
            .stage_plan_params
            .unwrap_or_else(|| build_credential_store_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_credential_store_port_payload`].
#[derive(Default)]
pub struct CredentialStorePortPayloadOverrides {
    /// Optional replacement execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement lease authority.
    pub lease_authority: Option<CredentialStoreLeaseAuthority>,
    /// Optional replacement invocation envelope.
    pub envelope: Option<CredentialStoreInvocationEnvelope>,
}

/// Builds valid move-only [`CredentialStorePortPayload`] defaulting to `AdapterManagedLease` and a `Fresh` envelope.
#[must_use]
pub fn build_credential_store_port_payload(
    overrides: CredentialStorePortPayloadOverrides,
) -> CredentialStorePortPayload {
    CredentialStorePortPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        lease_authority: overrides
            .lease_authority
            .unwrap_or(CredentialStoreLeaseAuthority::AdapterManagedLease),
        envelope: overrides.envelope.unwrap_or_else(|| {
            CredentialStoreInvocationEnvelope::Fresh(build_credential_store_input(
                Default::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_single_slot_irreversible_receipt_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSlotIrreversibleReceiptParamsOverrides {
    /// Optional replacement adapter member identifier.
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement single-slot irreversible operation kind.
    pub operation: Option<SingleSlotIrreversibleOperationKind>,
    /// Optional replacement target wrapping-key slot identifier.
    pub target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement symmetric wrapping-key width class.
    pub wrapping_key_width: Option<WrappingKeyWidthClass>,
    /// Optional replacement settled fencing token.
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds valid [`SingleSlotIrreversibleReceiptParams`] defaulting to `StoreWrappingKey` on `MacosKeychain` at `Bits256`.
#[must_use]
pub fn build_single_slot_irreversible_receipt_params(
    overrides: SingleSlotIrreversibleReceiptParamsOverrides,
) -> SingleSlotIrreversibleReceiptParams {
    SingleSlotIrreversibleReceiptParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        operation: overrides
            .operation
            .unwrap_or(SingleSlotIrreversibleOperationKind::StoreWrappingKey),
        target_slot_id: overrides
            .target_slot_id
            .unwrap_or_else(|| build_wrapping_key_slot_id(Default::default())),
        wrapping_key_width: overrides
            .wrapping_key_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
    }
}

/// Optional field overrides for [`build_load_wrapping_key_receipt_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoadWrappingKeyReceiptParamsOverrides {
    /// Optional replacement adapter member identifier.
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement active target wrapping-key slot identifier.
    pub target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement symmetric wrapping-key width class.
    pub wrapping_key_width: Option<WrappingKeyWidthClass>,
}

/// Builds valid [`LoadWrappingKeyReceiptParams`] defaulting to `MacosKeychain` at `Bits256`.
#[must_use]
pub fn build_load_wrapping_key_receipt_params(
    overrides: LoadWrappingKeyReceiptParamsOverrides,
) -> LoadWrappingKeyReceiptParams {
    LoadWrappingKeyReceiptParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        target_slot_id: overrides
            .target_slot_id
            .unwrap_or_else(|| build_wrapping_key_slot_id(Default::default())),
        wrapping_key_width: overrides
            .wrapping_key_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
    }
}

/// Optional field overrides for [`build_slot_transition_receipt_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotTransitionReceiptParamsOverrides {
    /// Optional replacement adapter member identifier.
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement slot-transition operation kind.
    pub operation: Option<SlotTransitionOperationKind>,
    /// Optional replacement distinct wrapping-key slot pair.
    pub slot_pair: Option<DistinctWrappingKeySlotPair>,
    /// Optional replacement symmetric wrapping-key width class.
    pub wrapping_key_width: Option<WrappingKeyWidthClass>,
    /// Optional replacement settled fencing token.
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds valid [`SlotTransitionReceiptParams`] defaulting to `RotateWrappingKey` on `MacosKeychain` at `Bits256`.
#[must_use]
pub fn build_slot_transition_receipt_params(
    overrides: SlotTransitionReceiptParamsOverrides,
) -> SlotTransitionReceiptParams {
    SlotTransitionReceiptParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        operation: overrides
            .operation
            .unwrap_or(SlotTransitionOperationKind::RotateWrappingKey),
        slot_pair: overrides
            .slot_pair
            .unwrap_or_else(|| build_distinct_wrapping_key_slot_pair(Default::default())),
        wrapping_key_width: overrides
            .wrapping_key_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
    }
}

/// Optional field overrides for [`build_credential_store_slot_receipt_constructor_params`] and [`build_credential_store_slot_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotReceiptConstructorParamsOverrides {
    /// Optional replacement adapter member identifier.
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement slot subject.
    pub slot_subject: Option<CredentialStoreSlotSubject>,
    /// Optional replacement symmetric wrapping-key width class.
    pub wrapping_key_width: Option<WrappingKeyWidthClass>,
    /// Optional replacement resulting slot lifecycle state.
    pub resulting_slot_state: Option<WrappingKeySlotLifecycleState>,
    /// Optional replacement output-slot custody mode.
    pub outcome_custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement settled fencing token (`Some(None)` clears it).
    pub settled_fencing_token: Option<Option<FencingToken>>,
}

/// Builds valid [`CredentialStoreSlotReceiptConstructorParams`] defaulting to a `StoreWrappingKey` `Provisional` `PublicMultiUse` receipt.
#[must_use]
pub fn build_credential_store_slot_receipt_constructor_params(
    overrides: CredentialStoreSlotReceiptConstructorParamsOverrides,
) -> CredentialStoreSlotReceiptConstructorParams {
    CredentialStoreSlotReceiptConstructorParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        slot_subject: overrides.slot_subject.unwrap_or_else(|| {
            CredentialStoreSlotSubject::SingleSlot {
                target_slot_id: build_wrapping_key_slot_id(Default::default()),
            }
        }),
        wrapping_key_width: overrides
            .wrapping_key_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
        resulting_slot_state: overrides
            .resulting_slot_state
            .unwrap_or(WrappingKeySlotLifecycleState::Provisional),
        outcome_custody_mode: overrides
            .outcome_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(|| Some(build_fencing_token(Default::default()))),
    }
}

/// Builds a validated [`CredentialStoreSlotReceipt`] via [`CredentialStoreSlotReceipt::try_new`].
#[must_use]
pub fn build_credential_store_slot_receipt(
    overrides: CredentialStoreSlotReceiptConstructorParamsOverrides,
) -> CredentialStoreSlotReceipt {
    CredentialStoreSlotReceipt::try_new(build_credential_store_slot_receipt_constructor_params(
        overrides,
    ))
    .expect(
        "built CredentialStoreSlotReceiptConstructorParams satisfy CredentialStoreSlotReceipt::try_new invariants",
    )
}

/// Optional field overrides for [`build_loaded_wrapping_key_output_params`].
#[derive(Clone, Default)]
pub struct LoadedWrappingKeyOutputParamsOverrides {
    /// Optional replacement load receipt parameters.
    pub receipt_params: Option<LoadWrappingKeyReceiptParams>,
    /// Optional replacement loaded wrapping-key `SecretWrapper`.
    pub loaded_wrapping_key: Option<SecretWrapper>,
}

/// Builds valid [`LoadedWrappingKeyOutputParams`] defaulting to a 256-bit active load receipt and matching 256-bit wrapping-key `SecretWrapper`.
#[must_use]
pub fn build_loaded_wrapping_key_output_params(
    overrides: LoadedWrappingKeyOutputParamsOverrides,
) -> LoadedWrappingKeyOutputParams {
    LoadedWrappingKeyOutputParams {
        receipt_params: overrides
            .receipt_params
            .unwrap_or_else(|| build_load_wrapping_key_receipt_params(Default::default())),
        loaded_wrapping_key: overrides.loaded_wrapping_key.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_credential_store_output_constructor_params`] and [`build_credential_store_output`].
#[derive(Clone, Default)]
pub struct CredentialStoreOutputConstructorParamsOverrides {
    /// Optional replacement validated slot receipt.
    pub slot_receipt: Option<CredentialStoreSlotReceipt>,
    /// Optional replacement loaded wrapping key (`Some(None)` clears it).
    pub loaded_wrapping_key: Option<Option<SecretWrapper>>,
}

/// Builds valid [`CredentialStoreOutputConstructorParams`] defaulting to a `StoreWrappingKey` receipt with `None` loaded wrapping key.
#[must_use]
pub fn build_credential_store_output_constructor_params(
    overrides: CredentialStoreOutputConstructorParamsOverrides,
) -> CredentialStoreOutputConstructorParams {
    CredentialStoreOutputConstructorParams {
        slot_receipt: overrides
            .slot_receipt
            .unwrap_or_else(|| build_credential_store_slot_receipt(Default::default())),
        loaded_wrapping_key: overrides.loaded_wrapping_key.unwrap_or(None),
    }
}

/// Builds a validated [`CredentialStoreOutput`] via [`CredentialStoreOutput::try_new`].
#[must_use]
pub fn build_credential_store_output(
    overrides: CredentialStoreOutputConstructorParamsOverrides,
) -> CredentialStoreOutput {
    CredentialStoreOutput::try_new(build_credential_store_output_constructor_params(overrides))
        .expect(
            "built CredentialStoreOutputConstructorParams satisfy CredentialStoreOutput::try_new invariants",
        )
}

/// Optional field overrides for [`build_credential_store_output_parts`].
#[derive(Clone, Default)]
pub struct CredentialStoreOutputPartsOverrides {
    /// Optional replacement validated slot receipt.
    pub slot_receipt: Option<CredentialStoreSlotReceipt>,
    /// Optional replacement loaded wrapping key (`Some(None)` clears it).
    pub loaded_wrapping_key: Option<Option<SecretWrapper>>,
}

/// Builds valid [`CredentialStoreOutputParts`] defaulting to a `StoreWrappingKey` receipt with `None` loaded wrapping key.
#[must_use]
pub fn build_credential_store_output_parts(
    overrides: CredentialStoreOutputPartsOverrides,
) -> CredentialStoreOutputParts {
    CredentialStoreOutputParts {
        slot_receipt: overrides
            .slot_receipt
            .unwrap_or_else(|| build_credential_store_slot_receipt(Default::default())),
        loaded_wrapping_key: overrides.loaded_wrapping_key.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_verify_output_slot_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyOutputSlotFormsParamsOverrides {
    /// Optional replacement expected static [`CredentialStoreOutputSlotForms`].
    pub expected_forms: Option<CredentialStoreOutputSlotForms>,
}

/// Builds valid [`VerifyOutputSlotFormsParams`].
#[must_use]
pub fn build_verify_output_slot_forms_params(
    overrides: VerifyOutputSlotFormsParamsOverrides,
) -> VerifyOutputSlotFormsParams {
    VerifyOutputSlotFormsParams {
        expected_forms: overrides
            .expected_forms
            .unwrap_or_else(|| build_credential_store_output_slot_forms(Default::default())),
    }
}

/// Optional field overrides for [`build_credential_store_slot_inspect_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotInspectParamsOverrides {
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement target wrapping-key slot identifier.
    pub target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement expected wrapping-key width class.
    pub expected_width: Option<WrappingKeyWidthClass>,
}

/// Builds valid [`CredentialStoreSlotInspectParams`].
#[must_use]
pub fn build_credential_store_slot_inspect_params(
    overrides: CredentialStoreSlotInspectParamsOverrides,
) -> CredentialStoreSlotInspectParams {
    CredentialStoreSlotInspectParams {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        target_slot_id: overrides
            .target_slot_id
            .unwrap_or_else(|| build_wrapping_key_slot_id(Default::default())),
        expected_width: overrides
            .expected_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
    }
}

/// Optional field overrides for [`build_credential_store_slot_inspect_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotInspectPayloadOverrides {
    /// Optional replacement execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement active fencing token.
    pub fencing_token: Option<FencingToken>,
}

/// Builds valid [`CredentialStoreSlotInspectPayload`].
#[must_use]
pub fn build_credential_store_slot_inspect_payload(
    overrides: CredentialStoreSlotInspectPayloadOverrides,
) -> CredentialStoreSlotInspectPayload {
    CredentialStoreSlotInspectPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
    }
}

/// Optional field overrides for [`build_credential_store_observed_slot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreObservedSlotOverrides {
    /// Optional replacement symmetric wrapping-key width class.
    pub wrapping_key_width: Option<WrappingKeyWidthClass>,
    /// Optional replacement slot lifecycle state.
    pub lifecycle_state: Option<WrappingKeySlotLifecycleState>,
    /// Optional replacement recorded fencing token (`Some(None)` clears it).
    pub recorded_fencing_token: Option<Option<FencingToken>>,
}

/// Builds valid [`CredentialStoreObservedSlot`] defaulting to `Bits256`, `Active`, and `Some(FencingToken::initial())`.
#[must_use]
pub fn build_credential_store_observed_slot(
    overrides: CredentialStoreObservedSlotOverrides,
) -> CredentialStoreObservedSlot {
    CredentialStoreObservedSlot {
        wrapping_key_width: overrides
            .wrapping_key_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
        lifecycle_state: overrides
            .lifecycle_state
            .unwrap_or(WrappingKeySlotLifecycleState::Active),
        recorded_fencing_token: overrides
            .recorded_fencing_token
            .unwrap_or_else(|| Some(build_fencing_token(Default::default()))),
    }
}

/// Optional field overrides for [`build_credential_store_slot_inspection_params`] and [`build_credential_store_slot_inspection`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotInspectionParamsOverrides {
    /// Optional replacement adapter member identifier.
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement inspected wrapping-key slot identifier.
    pub target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement slot observation.
    pub observation: Option<CredentialStoreSlotObservation>,
}

/// Builds valid [`CredentialStoreSlotInspectionParams`].
#[must_use]
pub fn build_credential_store_slot_inspection_params(
    overrides: CredentialStoreSlotInspectionParamsOverrides,
) -> CredentialStoreSlotInspectionParams {
    CredentialStoreSlotInspectionParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        target_slot_id: overrides
            .target_slot_id
            .unwrap_or_else(|| build_wrapping_key_slot_id(Default::default())),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        observation: overrides.observation.unwrap_or_else(|| {
            CredentialStoreSlotObservation::Occupied(build_credential_store_observed_slot(
                Default::default(),
            ))
        }),
    }
}

/// Builds a valid [`CredentialStoreSlotInspection`] via [`CredentialStoreSlotInspection::new`].
#[must_use]
pub fn build_credential_store_slot_inspection(
    overrides: CredentialStoreSlotInspectionParamsOverrides,
) -> CredentialStoreSlotInspection {
    CredentialStoreSlotInspection::new(build_credential_store_slot_inspection_params(overrides))
}
