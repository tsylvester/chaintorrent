//! Reusable `test-support` builders for `SampleIdempotencyMemberError`, `IdempotencyStoreCause`, move-only single-use recovery slots, and `IdempotencyStoreErrorInstrumentationView` in [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    build_claim_voucher_product, build_signed_intent_product,
};

use crate::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};

use super::interface::{
    DeduplicationConflictProjection, DynErrorSourceRef, IdempotencyStoreCause,
    IdempotencyStoreCauseKind, IdempotencyStoreDisposition,
    IdempotencyStoreErrorInstrumentationView, IdempotencyStoreRefusalKind,
    IdempotencyStoreSlotKind, RecoveredClaimVoucherSlot, RecoveredDeploymentAllocationSlot,
    RecoveredIssuanceSecretSlot, RecoveredRawWrapperSlot, RecoveredSignedIntentSlot,
    RecoveredSingleUseInputs, RecoveredSingleUseSlotSummary,
};
use super::mock_settled_and_refusal_detail::build_idempotency_store_refusal_detail;

/// Thread-safe sample concrete/adapter member error (`Send + Sync + 'static`) for proving opaque member-source downcasting across unit and port-contract tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleIdempotencyMemberError {
    /// Deterministic numeric adapter failure code.
    pub code: u32,
    /// Owned secret-free adapter failure summary.
    pub detail: String,
}

impl Display for SampleIdempotencyMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample idempotency store member error ({}): {}",
            self.code, self.detail
        )
    }
}

impl std::error::Error for SampleIdempotencyMemberError {
    fn source(&self) -> Option<DynErrorSourceRef<'_>> {
        None
    }
}

/// Optional field overrides for [`build_sample_idempotency_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleIdempotencyMemberErrorOverrides {
    /// Optional replacement `code`.
    pub code: Option<u32>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
}

/// Builds a valid [`SampleIdempotencyMemberError`].
#[must_use]
pub fn build_sample_idempotency_member_error(
    overrides: SampleIdempotencyMemberErrorOverrides,
) -> SampleIdempotencyMemberError {
    SampleIdempotencyMemberError {
        code: overrides.code.unwrap_or(503_u32),
        detail: overrides
            .detail
            .unwrap_or_else(|| "simulated durable storage page write failure".to_owned()),
    }
}

/// Optional field overrides for [`build_idempotency_store_cause`].
#[derive(Default)]
pub struct IdempotencyStoreCauseOverrides {
    /// Optional explicit [`IdempotencyStoreCause`].
    pub cause: Option<IdempotencyStoreCause>,
}

/// Builds a valid [`IdempotencyStoreCause`].
#[must_use]
pub fn build_idempotency_store_cause(
    overrides: IdempotencyStoreCauseOverrides,
) -> IdempotencyStoreCause {
    overrides.cause.unwrap_or_else(|| {
        IdempotencyStoreCause::RefusalDetail(build_idempotency_store_refusal_detail(
            Default::default(),
        ))
    })
}

pub(super) const fn summarize_slot_form_const(
    slot_index: u16,
    slot_form: SingleUseCustodySlotForm,
) -> RecoveredSingleUseSlotSummary {
    let single_use_scope = slot_form.single_use_scope();
    let requires_at_rest_encryption = slot_form.requires_at_rest_encryption();
    let (secret_material_kind, raw_secret_form) = match slot_form {
        SingleUseCustodySlotForm::RawWrapper(form) => (form.material_kind(), form.secret_form()),
        SingleUseCustodySlotForm::IssuanceSecret(_) => {
            (Some(SecretMaterialKind::IssuanceSecret), None)
        }
        SingleUseCustodySlotForm::DeploymentAllocation(_)
        | SingleUseCustodySlotForm::SignedIntent(_)
        | SingleUseCustodySlotForm::ClaimVoucher(_) => (None, None),
    };
    let secret_custody_class = match secret_material_kind {
        Some(kind) => Some(kind.custody_class()),
        None => None,
    };
    RecoveredSingleUseSlotSummary {
        slot_index,
        slot_form,
        single_use_scope,
        secret_material_kind,
        secret_custody_class,
        raw_secret_form,
        requires_at_rest_encryption,
    }
}

/// Optional field overrides for [`build_recovered_single_use_slot_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecoveredSingleUseSlotSummaryOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`SingleUseCustodySlotForm`].
    pub slot_form: Option<SingleUseCustodySlotForm>,
    /// Optional replacement [`SingleUseScope`].
    pub single_use_scope: Option<SingleUseScope>,
    /// Optional explicit `Option<SecretMaterialKind>`.
    pub secret_material_kind: Option<Option<SecretMaterialKind>>,
    /// Optional explicit `Option<SecretCustodyClass>`.
    pub secret_custody_class: Option<Option<SecretCustodyClass>>,
    /// Optional explicit `Option<SecretFormDescriptor>`.
    pub raw_secret_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `requires_at_rest_encryption`.
    pub requires_at_rest_encryption: Option<bool>,
}

/// Builds a valid [`RecoveredSingleUseSlotSummary`].
#[must_use]
pub fn build_recovered_single_use_slot_summary(
    overrides: RecoveredSingleUseSlotSummaryOverrides,
) -> RecoveredSingleUseSlotSummary {
    let slot_index = overrides.slot_index.unwrap_or(0_u16);
    let slot_form = overrides
        .slot_form
        .unwrap_or(SingleUseCustodySlotForm::SignedIntent(
            SignedIntentFormDescriptor::EvmEip712,
        ));
    let base = summarize_slot_form_const(slot_index, slot_form);
    RecoveredSingleUseSlotSummary {
        slot_index: base.slot_index,
        slot_form: base.slot_form,
        single_use_scope: overrides.single_use_scope.unwrap_or(base.single_use_scope),
        secret_material_kind: overrides
            .secret_material_kind
            .unwrap_or(base.secret_material_kind),
        secret_custody_class: overrides
            .secret_custody_class
            .unwrap_or(base.secret_custody_class),
        raw_secret_form: overrides.raw_secret_form.unwrap_or(base.raw_secret_form),
        requires_at_rest_encryption: overrides
            .requires_at_rest_encryption
            .unwrap_or(base.requires_at_rest_encryption),
    }
}

/// Optional field overrides for [`build_recovered_raw_wrapper_slot`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveredRawWrapperSlotOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub slot_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`RecoveredRawWrapperSlot`].
#[must_use]
pub fn build_recovered_raw_wrapper_slot(
    overrides: RecoveredRawWrapperSlotOverrides,
) -> RecoveredRawWrapperSlot {
    let slot_index = overrides.slot_index.unwrap_or(0_u16);
    match (overrides.slot_form, overrides.wrapper) {
        (Some(slot_form), Some(wrapper)) => RecoveredRawWrapperSlot {
            slot_index,
            slot_form,
            wrapper,
        },
        (Some(slot_form), None) => {
            let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(slot_form),
                material: None,
            });
            RecoveredRawWrapperSlot {
                slot_index,
                slot_form,
                wrapper,
            }
        }
        (None, Some(wrapper)) => RecoveredRawWrapperSlot {
            slot_index,
            slot_form: wrapper.form_descriptor(),
            wrapper,
        },
        (None, None) => {
            let wrapper = build_single_use_wrapper(Default::default());
            RecoveredRawWrapperSlot {
                slot_index,
                slot_form: wrapper.form_descriptor(),
                wrapper,
            }
        }
    }
}

/// Optional field overrides for [`build_recovered_deployment_allocation_slot`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveredDeploymentAllocationSlotOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`DeploymentIdFormDescriptor`].
    pub slot_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement move-only [`SingleUseDeploymentId`].
    pub product: Option<SingleUseDeploymentId>,
}

/// Builds a valid move-only [`RecoveredDeploymentAllocationSlot`].
#[must_use]
pub fn build_recovered_deployment_allocation_slot(
    overrides: RecoveredDeploymentAllocationSlotOverrides,
) -> RecoveredDeploymentAllocationSlot {
    let slot_index = overrides.slot_index.unwrap_or(1_u16);
    match (overrides.slot_form, overrides.product) {
        (Some(slot_form), Some(product)) => RecoveredDeploymentAllocationSlot {
            slot_index,
            slot_form,
            product,
        },
        (Some(slot_form), None) => {
            let product =
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(slot_form),
                    view: None,
                });
            RecoveredDeploymentAllocationSlot {
                slot_index,
                slot_form,
                product,
            }
        }
        (None, Some(product)) => RecoveredDeploymentAllocationSlot {
            slot_index,
            slot_form: product.form_descriptor(),
            product,
        },
        (None, None) => {
            let product = build_single_use_deployment_id(Default::default());
            RecoveredDeploymentAllocationSlot {
                slot_index,
                slot_form: product.form_descriptor(),
                product,
            }
        }
    }
}

/// Optional field overrides for [`build_recovered_issuance_secret_slot`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveredIssuanceSecretSlotOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`IssuanceSecretFormDescriptor`].
    pub slot_form: Option<IssuanceSecretFormDescriptor>,
    /// Optional replacement move-only [`IssuanceSecretProduct`].
    pub product: Option<IssuanceSecretProduct>,
}

/// Builds a valid move-only [`RecoveredIssuanceSecretSlot`].
#[must_use]
pub fn build_recovered_issuance_secret_slot(
    overrides: RecoveredIssuanceSecretSlotOverrides,
) -> RecoveredIssuanceSecretSlot {
    let slot_index = overrides.slot_index.unwrap_or(2_u16);
    match (overrides.slot_form, overrides.product) {
        (Some(slot_form), Some(product)) => RecoveredIssuanceSecretSlot {
            slot_index,
            slot_form,
            product,
        },
        (Some(slot_form), None) => {
            let product =
                build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(slot_form),
                    view: None,
                });
            RecoveredIssuanceSecretSlot {
                slot_index,
                slot_form,
                product,
            }
        }
        (None, Some(product)) => RecoveredIssuanceSecretSlot {
            slot_index,
            slot_form: product.form_descriptor(),
            product,
        },
        (None, None) => {
            let product = build_issuance_secret_product(Default::default());
            RecoveredIssuanceSecretSlot {
                slot_index,
                slot_form: product.form_descriptor(),
                product,
            }
        }
    }
}

/// Optional field overrides for [`build_recovered_signed_intent_slot`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveredSignedIntentSlotOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub slot_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement move-only [`SignedIntentProduct`].
    pub product: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`RecoveredSignedIntentSlot`].
#[must_use]
pub fn build_recovered_signed_intent_slot(
    overrides: RecoveredSignedIntentSlotOverrides,
) -> RecoveredSignedIntentSlot {
    let slot_index = overrides.slot_index.unwrap_or(3_u16);
    match (overrides.slot_form, overrides.product) {
        (Some(slot_form), Some(product)) => RecoveredSignedIntentSlot {
            slot_index,
            slot_form,
            product,
        },
        (Some(slot_form), None) => {
            let product = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(slot_form),
                view: None,
            });
            RecoveredSignedIntentSlot {
                slot_index,
                slot_form,
                product,
            }
        }
        (None, Some(product)) => RecoveredSignedIntentSlot {
            slot_index,
            slot_form: product.form_descriptor(),
            product,
        },
        (None, None) => {
            let product = build_signed_intent_product(Default::default());
            RecoveredSignedIntentSlot {
                slot_index,
                slot_form: product.form_descriptor(),
                product,
            }
        }
    }
}

/// Optional field overrides for [`build_recovered_claim_voucher_slot`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveredClaimVoucherSlotOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub slot_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement move-only [`ClaimVoucherProduct`].
    pub product: Option<ClaimVoucherProduct>,
}

/// Builds a valid move-only [`RecoveredClaimVoucherSlot`].
#[must_use]
pub fn build_recovered_claim_voucher_slot(
    overrides: RecoveredClaimVoucherSlotOverrides,
) -> RecoveredClaimVoucherSlot {
    let slot_index = overrides.slot_index.unwrap_or(4_u16);
    match (overrides.slot_form, overrides.product) {
        (Some(slot_form), Some(product)) => RecoveredClaimVoucherSlot {
            slot_index,
            slot_form,
            product,
        },
        (Some(slot_form), None) => {
            let product = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(slot_form),
                view: None,
            });
            RecoveredClaimVoucherSlot {
                slot_index,
                slot_form,
                product,
            }
        }
        (None, Some(product)) => RecoveredClaimVoucherSlot {
            slot_index,
            slot_form: product.form_descriptor(),
            product,
        },
        (None, None) => {
            let product = build_claim_voucher_product(Default::default());
            RecoveredClaimVoucherSlot {
                slot_index,
                slot_form: product.form_descriptor(),
                product,
            }
        }
    }
}

/// Optional field overrides for [`build_recovered_single_use_inputs`].
#[derive(Default)]
pub struct RecoveredSingleUseInputsOverrides {
    /// Optional replacement `raw_wrappers` partition.
    pub raw_wrappers: Option<Vec<RecoveredRawWrapperSlot>>,
    /// Optional replacement `deployment_allocations` partition.
    pub deployment_allocations: Option<Vec<RecoveredDeploymentAllocationSlot>>,
    /// Optional replacement `issuance_secrets` partition.
    pub issuance_secrets: Option<Vec<RecoveredIssuanceSecretSlot>>,
    /// Optional replacement `signed_intents` partition.
    pub signed_intents: Option<Vec<RecoveredSignedIntentSlot>>,
    /// Optional replacement `claim_vouchers` partition.
    pub claim_vouchers: Option<Vec<RecoveredClaimVoucherSlot>>,
}

/// Builds a valid move-only [`RecoveredSingleUseInputs`].
#[must_use]
pub fn build_recovered_single_use_inputs(
    overrides: RecoveredSingleUseInputsOverrides,
) -> RecoveredSingleUseInputs {
    RecoveredSingleUseInputs {
        raw_wrappers: overrides
            .raw_wrappers
            .unwrap_or_else(|| vec![build_recovered_raw_wrapper_slot(Default::default())]),
        deployment_allocations: overrides.deployment_allocations.unwrap_or_default(),
        issuance_secrets: overrides.issuance_secrets.unwrap_or_default(),
        signed_intents: overrides.signed_intents.unwrap_or_default(),
        claim_vouchers: overrides.claim_vouchers.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_idempotency_store_error_instrumentation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreErrorInstrumentationViewOverrides {
    /// Optional replacement [`IdempotencyStoreDisposition`].
    pub disposition: Option<IdempotencyStoreDisposition>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional replacement [`IdempotencyStoreCauseKind`].
    pub cause_kind: Option<IdempotencyStoreCauseKind>,
    /// Optional explicit `Option<IdempotencyStoreRefusalKind>`.
    pub refusal_kind: Option<Option<IdempotencyStoreRefusalKind>>,
    /// Optional explicit `Option<IdempotencyStoreSlotKind>`.
    pub rejected_slot: Option<Option<IdempotencyStoreSlotKind>>,
    /// Optional explicit `Option<ObservedSettlementFactKind>`.
    pub replayed_fact_kind: Option<Option<ObservedSettlementFactKind>>,
    /// Optional explicit `Option<DeduplicationConflictProjection>`.
    pub deduplication_conflict: Option<Option<DeduplicationConflictProjection>>,
    /// Optional replacement `unconsumed_slots`.
    pub unconsumed_slots: Option<Vec<RecoveredSingleUseSlotSummary>>,
}

/// Builds a valid [`IdempotencyStoreErrorInstrumentationView`].
#[must_use]
pub fn build_idempotency_store_error_instrumentation_view(
    overrides: IdempotencyStoreErrorInstrumentationViewOverrides,
) -> IdempotencyStoreErrorInstrumentationView {
    let cause_kind = overrides
        .cause_kind
        .unwrap_or(IdempotencyStoreCauseKind::RefusalDetail);
    let default_refusal_kind = match cause_kind {
        IdempotencyStoreCauseKind::MemberSource => None,
        IdempotencyStoreCauseKind::RefusalDetail => {
            Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
        }
    };
    IdempotencyStoreErrorInstrumentationView {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStoreDisposition::ValueRefusal),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        cause_kind,
        refusal_kind: overrides.refusal_kind.unwrap_or(default_refusal_kind),
        rejected_slot: overrides.rejected_slot.unwrap_or(None),
        replayed_fact_kind: overrides.replayed_fact_kind.unwrap_or(None),
        deduplication_conflict: overrides.deduplication_conflict.unwrap_or(None),
        unconsumed_slots: overrides.unconsumed_slots.unwrap_or_default(),
    }
}
