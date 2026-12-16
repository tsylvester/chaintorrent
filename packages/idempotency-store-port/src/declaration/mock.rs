//! Reusable `test-support` builders for namespace, timing-policy, input-fingerprint, and single-use custody types in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, build_keyed_digest};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};

use super::interface::{
    CustodyStorageEnvelope, EncryptedCustodySlotRecord,
    EncryptedCustodySlotRecordConstructorParams, IdempotencyNamespace,
    IdempotencyNamespaceConstructorParams, IdempotencyStoreDeclarationError,
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, LeaseDurationBounds,
    LeaseDurationBoundsConstructorParams, MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS,
    MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, RetentionBounds, RetentionBoundsConstructorParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodySlotRejectedError, SingleUseCustodyValue,
};

/// Default holder-scoped namespace string used by [`build_idempotency_namespace`].
pub(super) const DEFAULT_NAMESPACE: &str = "orchestrator.stage.settlement";
pub(super) const DEFAULT_LEASE_DURATION_MILLIS: u64 = 5_000;
pub(super) const DEFAULT_RETENTION_DURATION_MILLIS: u64 = 86_400_000;
pub(super) const DEFAULT_ENCRYPTED_CIPHERTEXT_LEN: usize = 32;
pub(super) const DEFAULT_PUBLIC_CUSTODY_LEN: usize = 32;

pub(super) const fn default_custody_slot_form(encrypted: bool) -> SingleUseCustodySlotForm {
    if encrypted {
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        )
    } else {
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712)
    }
}

/// Optional field overrides for [`build_idempotency_namespace_constructor_params`] and [`build_idempotency_namespace`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyNamespaceConstructorParamsOverrides {
    /// Optional replacement namespace string.
    pub namespace: Option<String>,
}

/// Alias for [`IdempotencyNamespaceConstructorParamsOverrides`].
pub type IdempotencyNamespaceOverrides = IdempotencyNamespaceConstructorParamsOverrides;

/// Builds a valid [`IdempotencyNamespaceConstructorParams`] with documented defaults.
#[must_use]
pub fn build_idempotency_namespace_constructor_params(
    overrides: IdempotencyNamespaceConstructorParamsOverrides,
) -> IdempotencyNamespaceConstructorParams {
    IdempotencyNamespaceConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
    }
}

/// Builds a valid [`IdempotencyNamespace`] via [`IdempotencyNamespace::try_new`].
#[must_use]
pub fn build_idempotency_namespace(
    overrides: IdempotencyNamespaceOverrides,
) -> IdempotencyNamespace {
    IdempotencyNamespace::try_new(build_idempotency_namespace_constructor_params(overrides))
        .expect("built IdempotencyNamespaceConstructorParams satisfy canonical namespace syntax")
}

/// Optional field overrides for [`build_lease_duration_bounds_constructor_params`] and [`build_lease_duration_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LeaseDurationBoundsConstructorParamsOverrides {
    /// Optional replacement `min_millis`.
    pub min_millis: Option<u64>,
    /// Optional replacement `max_millis`.
    pub max_millis: Option<u64>,
}

/// Alias for [`LeaseDurationBoundsConstructorParamsOverrides`].
pub type LeaseDurationBoundsOverrides = LeaseDurationBoundsConstructorParamsOverrides;

/// Builds a valid [`LeaseDurationBoundsConstructorParams`].
#[must_use]
pub fn build_lease_duration_bounds_constructor_params(
    overrides: LeaseDurationBoundsConstructorParamsOverrides,
) -> LeaseDurationBoundsConstructorParams {
    LeaseDurationBoundsConstructorParams {
        min_millis: overrides.min_millis.unwrap_or(MIN_LEASE_DURATION_MILLIS),
        max_millis: overrides.max_millis.unwrap_or(MAX_LEASE_DURATION_MILLIS),
    }
}

/// Builds a valid [`LeaseDurationBounds`] via [`LeaseDurationBounds::try_new`].
#[must_use]
pub fn build_lease_duration_bounds(overrides: LeaseDurationBoundsOverrides) -> LeaseDurationBounds {
    LeaseDurationBounds::try_new(build_lease_duration_bounds_constructor_params(overrides))
        .expect("built LeaseDurationBoundsConstructorParams satisfy lease duration ceilings")
}

/// Optional field overrides for [`build_retention_bounds_constructor_params`] and [`build_retention_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RetentionBoundsConstructorParamsOverrides {
    /// Optional replacement `min_millis`.
    pub min_millis: Option<u64>,
    /// Optional replacement `max_millis`.
    pub max_millis: Option<u64>,
}

/// Alias for [`RetentionBoundsConstructorParamsOverrides`].
pub type RetentionBoundsOverrides = RetentionBoundsConstructorParamsOverrides;

/// Builds a valid [`RetentionBoundsConstructorParams`].
#[must_use]
pub fn build_retention_bounds_constructor_params(
    overrides: RetentionBoundsConstructorParamsOverrides,
) -> RetentionBoundsConstructorParams {
    RetentionBoundsConstructorParams {
        min_millis: overrides
            .min_millis
            .unwrap_or(MIN_RETENTION_DURATION_MILLIS),
        max_millis: overrides
            .max_millis
            .unwrap_or(MAX_RETENTION_DURATION_MILLIS),
    }
}

/// Builds a valid [`RetentionBounds`] via [`RetentionBounds::try_new`].
#[must_use]
pub fn build_retention_bounds(overrides: RetentionBoundsOverrides) -> RetentionBounds {
    RetentionBounds::try_new(build_retention_bounds_constructor_params(overrides))
        .expect("built RetentionBoundsConstructorParams satisfy retention duration ceilings")
}

/// Optional field overrides for [`build_retention_and_lease_policy_constructor_params`] and [`build_retention_and_lease_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RetentionAndLeasePolicyConstructorParamsOverrides {
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
    /// Optional replacement `retention_duration_millis`.
    pub retention_duration_millis: Option<u64>,
}

/// Alias for [`RetentionAndLeasePolicyConstructorParamsOverrides`].
pub type RetentionAndLeasePolicyOverrides = RetentionAndLeasePolicyConstructorParamsOverrides;

/// Builds a valid [`RetentionAndLeasePolicyConstructorParams`].
#[must_use]
pub fn build_retention_and_lease_policy_constructor_params(
    overrides: RetentionAndLeasePolicyConstructorParamsOverrides,
) -> RetentionAndLeasePolicyConstructorParams {
    let lease_duration_millis = overrides
        .lease_duration_millis
        .unwrap_or(DEFAULT_LEASE_DURATION_MILLIS);
    let retention_duration_millis = overrides
        .retention_duration_millis
        .unwrap_or_else(|| DEFAULT_RETENTION_DURATION_MILLIS.max(lease_duration_millis));
    RetentionAndLeasePolicyConstructorParams {
        lease_duration_millis,
        retention_duration_millis,
    }
}

/// Builds a valid [`RetentionAndLeasePolicy`] via [`RetentionAndLeasePolicy::try_new`].
#[must_use]
pub fn build_retention_and_lease_policy(
    overrides: RetentionAndLeasePolicyOverrides,
) -> RetentionAndLeasePolicy {
    RetentionAndLeasePolicy::try_new(build_retention_and_lease_policy_constructor_params(
        overrides,
    ))
    .expect("built RetentionAndLeasePolicyConstructorParams satisfy timing policy bounds")
}

/// Optional field overrides for [`build_input_fingerprint_slot_constructor_params`] and [`build_input_fingerprint_slot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InputFingerprintSlotConstructorParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`InputFingerprintSlotForm`].
    pub slot_form: Option<InputFingerprintSlotForm>,
    /// Optional replacement [`KeyedDigest`].
    pub slot_digest: Option<KeyedDigest>,
}

/// Alias for [`InputFingerprintSlotConstructorParamsOverrides`].
pub type InputFingerprintSlotOverrides = InputFingerprintSlotConstructorParamsOverrides;

/// Builds a valid [`InputFingerprintSlotConstructorParams`].
#[must_use]
pub fn build_input_fingerprint_slot_constructor_params(
    overrides: InputFingerprintSlotConstructorParamsOverrides,
) -> InputFingerprintSlotConstructorParams {
    InputFingerprintSlotConstructorParams {
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        slot_form: overrides
            .slot_form
            .unwrap_or(InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            }),
        slot_digest: overrides
            .slot_digest
            .unwrap_or_else(|| build_keyed_digest(Default::default())),
    }
}

/// Builds a valid [`InputFingerprintSlot`] via [`InputFingerprintSlot::try_new`].
#[must_use]
pub fn build_input_fingerprint_slot(
    overrides: InputFingerprintSlotOverrides,
) -> InputFingerprintSlot {
    InputFingerprintSlot::try_new(build_input_fingerprint_slot_constructor_params(overrides))
        .expect(
            "built InputFingerprintSlotConstructorParams carry bounded form and non-zero digest",
        )
}

/// Optional field overrides for [`build_input_fingerprint_record_constructor_params`] and [`build_input_fingerprint_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputFingerprintRecordConstructorParamsOverrides {
    /// Optional replacement `composite_fingerprint`.
    pub composite_fingerprint: Option<InputFingerprint>,
    /// Optional replacement ordered [`InputFingerprintSlot`] vector.
    pub slots: Option<Vec<InputFingerprintSlot>>,
}

/// Alias for [`InputFingerprintRecordConstructorParamsOverrides`].
pub type InputFingerprintRecordOverrides = InputFingerprintRecordConstructorParamsOverrides;

/// Builds a valid [`InputFingerprintRecordConstructorParams`].
#[must_use]
pub fn build_input_fingerprint_record_constructor_params(
    overrides: InputFingerprintRecordConstructorParamsOverrides,
) -> InputFingerprintRecordConstructorParams {
    InputFingerprintRecordConstructorParams {
        composite_fingerprint: overrides
            .composite_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        slots: overrides
            .slots
            .unwrap_or_else(|| vec![build_input_fingerprint_slot(Default::default())]),
    }
}

/// Builds a valid [`InputFingerprintRecord`] via [`InputFingerprintRecord::try_new`].
#[must_use]
pub fn build_input_fingerprint_record(
    overrides: InputFingerprintRecordOverrides,
) -> InputFingerprintRecord {
    InputFingerprintRecord::try_new(build_input_fingerprint_record_constructor_params(overrides))
        .expect("built InputFingerprintRecordConstructorParams carry ascending non-empty slots")
}

pub(super) fn build_custody_value_for_form(
    form: SingleUseCustodySlotForm,
) -> SingleUseCustodyValue {
    match form {
        SingleUseCustodySlotForm::RawWrapper(single_use_form) => SingleUseCustodyValue::RawWrapper(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: None,
            }),
        ),
        SingleUseCustodySlotForm::DeploymentAllocation(deployment_form) => {
            SingleUseCustodyValue::DeploymentAllocation(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(deployment_form),
                    view: None,
                },
            ))
        }
        SingleUseCustodySlotForm::IssuanceSecret(issuance_form) => {
            SingleUseCustodyValue::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(issuance_form),
                    view: None,
                },
            ))
        }
        SingleUseCustodySlotForm::SignedIntent(intent_form) => SingleUseCustodyValue::SignedIntent(
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(intent_form),
                view: None,
            }),
        ),
        SingleUseCustodySlotForm::ClaimVoucher(voucher_form) => {
            SingleUseCustodyValue::ClaimVoucher(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(voucher_form),
                    view: None,
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_single_use_custody_value`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseCustodyValueOverrides {
    /// Optional target [`SingleUseCustodySlotForm`] selecting a matching wrapped value when `value` is `None`.
    pub slot_form: Option<SingleUseCustodySlotForm>,
    /// Optional explicit move-only [`SingleUseCustodyValue`].
    pub value: Option<SingleUseCustodyValue>,
}

/// Builds a valid move-only [`SingleUseCustodyValue`].
#[must_use]
pub fn build_single_use_custody_value(
    overrides: SingleUseCustodyValueOverrides,
) -> SingleUseCustodyValue {
    if let Some(value) = overrides.value {
        return value;
    }
    let form = overrides
        .slot_form
        .unwrap_or(SingleUseCustodySlotForm::RawWrapper(
            SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
            },
        ));
    build_custody_value_for_form(form)
}

/// Optional field overrides for [`build_single_use_custody_slot_constructor_params`] and [`build_single_use_custody_slot`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseCustodySlotConstructorParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`SingleUseCustodySlotForm`].
    pub slot_form: Option<SingleUseCustodySlotForm>,
    /// Optional replacement move-only [`SingleUseCustodyValue`].
    pub value: Option<SingleUseCustodyValue>,
}

/// Alias for [`SingleUseCustodySlotConstructorParamsOverrides`].
pub type SingleUseCustodySlotOverrides = SingleUseCustodySlotConstructorParamsOverrides;

/// Builds [`SingleUseCustodySlotConstructorParams`], aligning unspecified `slot_form` or `value` when only one is overridden.
#[must_use]
pub fn build_single_use_custody_slot_constructor_params(
    overrides: SingleUseCustodySlotConstructorParamsOverrides,
) -> SingleUseCustodySlotConstructorParams {
    let slot_index = overrides.slot_index.unwrap_or(0_u16);
    match (overrides.slot_form, overrides.value) {
        (Some(slot_form), Some(value)) => SingleUseCustodySlotConstructorParams {
            slot_index,
            slot_form,
            value,
        },
        (Some(slot_form), None) => SingleUseCustodySlotConstructorParams {
            slot_index,
            slot_form,
            value: build_custody_value_for_form(slot_form),
        },
        (None, Some(value)) => {
            let slot_form = value.slot_form();
            SingleUseCustodySlotConstructorParams {
                slot_index,
                slot_form,
                value,
            }
        }
        (None, None) => {
            let value = build_single_use_custody_value(Default::default());
            let slot_form = value.slot_form();
            SingleUseCustodySlotConstructorParams {
                slot_index,
                slot_form,
                value,
            }
        }
    }
}

/// Builds a valid move-only [`SingleUseCustodySlot`] via [`SingleUseCustodySlot::try_new`].
#[must_use]
pub fn build_single_use_custody_slot(
    overrides: SingleUseCustodySlotOverrides,
) -> SingleUseCustodySlot {
    SingleUseCustodySlot::try_new(build_single_use_custody_slot_constructor_params(overrides))
        .expect("built SingleUseCustodySlotConstructorParams carry eligible aligned custody forms")
}

/// Optional field overrides for [`build_single_use_custody_slot_rejected_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseCustodySlotRejectedErrorOverrides {
    /// Optional replacement [`IdempotencyStoreDeclarationError`] reason.
    pub reason: Option<IdempotencyStoreDeclarationError>,
    /// Optional replacement unconsumed move-only [`SingleUseCustodyValue`].
    pub unconsumed: Option<SingleUseCustodyValue>,
}

/// Builds a valid move-only [`SingleUseCustodySlotRejectedError`].
#[must_use]
pub fn build_single_use_custody_slot_rejected_error(
    overrides: SingleUseCustodySlotRejectedErrorOverrides,
) -> SingleUseCustodySlotRejectedError {
    let unconsumed = overrides
        .unconsumed
        .unwrap_or_else(|| build_single_use_custody_value(Default::default()));
    let actual_form = unconsumed.slot_form();
    let fallback_expected =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: DEFAULT_PUBLIC_CUSTODY_LEN,
        });
    let expected_form = if actual_form == fallback_expected {
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned)
    } else {
        fallback_expected
    };
    let reason =
        overrides
            .reason
            .unwrap_or(IdempotencyStoreDeclarationError::CustodySlotFormMismatch {
                expected_form,
                actual_form,
            });
    SingleUseCustodySlotRejectedError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Optional field overrides for [`build_encrypted_custody_slot_record_constructor_params`] and [`build_encrypted_custody_slot_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncryptedCustodySlotRecordConstructorParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`SingleUseCustodySlotForm`].
    pub slot_form: Option<SingleUseCustodySlotForm>,
    /// Optional replacement [`KeyedDigest`].
    pub payload_digest: Option<KeyedDigest>,
    /// Optional replacement [`CustodyStorageEnvelope`] (`None` aligns automatically with `slot_form`).
    pub storage_envelope: Option<CustodyStorageEnvelope>,
}

/// Alias for [`EncryptedCustodySlotRecordConstructorParamsOverrides`].
pub type EncryptedCustodySlotRecordOverrides = EncryptedCustodySlotRecordConstructorParamsOverrides;

/// Builds a valid [`EncryptedCustodySlotRecordConstructorParams`].
#[must_use]
pub fn build_encrypted_custody_slot_record_constructor_params(
    overrides: EncryptedCustodySlotRecordConstructorParamsOverrides,
) -> EncryptedCustodySlotRecordConstructorParams {
    let slot_form = overrides
        .slot_form
        .unwrap_or_else(|| default_custody_slot_form(true));
    let storage_envelope = overrides.storage_envelope.unwrap_or_else(|| {
        if slot_form.requires_at_rest_encryption() {
            CustodyStorageEnvelope::AtRestEncryptedCiphertext {
                ciphertext_bytes: vec![0xE1_u8; DEFAULT_ENCRYPTED_CIPHERTEXT_LEN],
            }
        } else {
            CustodyStorageEnvelope::CanonicalPublicBytes {
                encoded_bytes: vec![0xC2_u8; DEFAULT_PUBLIC_CUSTODY_LEN],
            }
        }
    });
    EncryptedCustodySlotRecordConstructorParams {
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        slot_form,
        payload_digest: overrides
            .payload_digest
            .unwrap_or_else(|| build_keyed_digest(Default::default())),
        storage_envelope,
    }
}

/// Builds a valid [`EncryptedCustodySlotRecord`] via [`EncryptedCustodySlotRecord::try_new`].
#[must_use]
pub fn build_encrypted_custody_slot_record(
    overrides: EncryptedCustodySlotRecordOverrides,
) -> EncryptedCustodySlotRecord {
    EncryptedCustodySlotRecord::try_new(build_encrypted_custody_slot_record_constructor_params(
        overrides,
    ))
    .expect("built EncryptedCustodySlotRecordConstructorParams satisfy custody persistence bounds")
}
