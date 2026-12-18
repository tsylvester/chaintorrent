//! Reusable `test-support` builders for single-slot fingerprints, stage-payload comparison/mismatch witnesses, and protocol-product custody types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, SignedIntentConstructorParamsOverrides,
    build_claim_voucher_product, build_signed_intent_product,
};

use super::interface::{
    CustodyEligibleProtocolProduct, IdempotencyNamespace, InputFingerprintSlot, NamespacedStageKey,
    ProtocolProductCustodySlotParams, ServiceDeduplicationIdentity,
    SingleSlotInputFingerprintParams, SingleUseCustodySlotForm, StagePayloadComparison,
    StagePayloadComparisonConstructorParams, StagePayloadFromStageKeyParams,
    StagePayloadMismatchWitness, StagePayloadMismatchWitnessConstructorParams,
};
use super::mock::{build_idempotency_namespace, build_input_fingerprint_slot};
use super::mock_keys_and_leases::{NamespacedStageKeyOverrides, build_namespaced_stage_key};

fn distinct_fingerprint(existing: InputFingerprint) -> InputFingerprint {
    let primary = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xD4_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    if primary != existing {
        primary
    } else {
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0xE5_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        })
    }
}

/// Optional field overrides for [`build_single_slot_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleSlotInputFingerprintParamsOverrides {
    /// Optional replacement `composite_fingerprint`.
    pub composite_fingerprint: Option<InputFingerprint>,
    /// Optional replacement [`InputFingerprintSlot`].
    pub slot: Option<InputFingerprintSlot>,
}

/// Builds a valid [`SingleSlotInputFingerprintParams`].
#[must_use]
pub fn build_single_slot_input_fingerprint_params(
    overrides: SingleSlotInputFingerprintParamsOverrides,
) -> SingleSlotInputFingerprintParams {
    SingleSlotInputFingerprintParams {
        composite_fingerprint: overrides
            .composite_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        slot: overrides
            .slot
            .unwrap_or_else(|| build_input_fingerprint_slot(Default::default())),
    }
}

/// Optional field overrides for [`build_stage_payload_from_stage_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagePayloadFromStageKeyParamsOverrides {
    /// Optional replacement [`NamespacedStageKey`].
    pub stage_key: Option<NamespacedStageKey>,
    /// Optional replacement `recorded_fingerprint`.
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `presented_fingerprint`.
    pub presented_fingerprint: Option<InputFingerprint>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` recorded deduplication.
    pub recorded_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` presented deduplication.
    pub presented_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
}

/// Builds a valid [`StagePayloadFromStageKeyParams`].
#[must_use]
pub fn build_stage_payload_from_stage_key_params(
    overrides: StagePayloadFromStageKeyParamsOverrides,
) -> StagePayloadFromStageKeyParams {
    let recorded_fingerprint = overrides
        .recorded_fingerprint
        .unwrap_or_else(|| build_input_fingerprint(Default::default()));
    let presented_fingerprint = overrides
        .presented_fingerprint
        .unwrap_or(recorded_fingerprint);
    StagePayloadFromStageKeyParams {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_namespaced_stage_key(Default::default())),
        recorded_fingerprint,
        presented_fingerprint,
        recorded_deduplication: overrides.recorded_deduplication.unwrap_or(None),
        presented_deduplication: overrides.presented_deduplication.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_stage_payload_comparison_constructor_params`] and [`build_stage_payload_comparison`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagePayloadComparisonConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `recorded_fingerprint`.
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `presented_fingerprint`.
    pub presented_fingerprint: Option<InputFingerprint>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` recorded deduplication.
    pub recorded_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` presented deduplication.
    pub presented_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
}

/// Alias for [`StagePayloadComparisonConstructorParamsOverrides`].
pub type StagePayloadComparisonOverrides = StagePayloadComparisonConstructorParamsOverrides;

/// Builds a valid [`StagePayloadComparisonConstructorParams`].
#[must_use]
pub fn build_stage_payload_comparison_constructor_params(
    overrides: StagePayloadComparisonConstructorParamsOverrides,
) -> StagePayloadComparisonConstructorParams {
    let default_stage = build_namespaced_stage_key(NamespacedStageKeyOverrides {
        namespace: overrides.namespace.clone(),
        ..Default::default()
    });
    let recorded_fingerprint = overrides
        .recorded_fingerprint
        .unwrap_or_else(|| build_input_fingerprint(Default::default()));
    let presented_fingerprint = overrides
        .presented_fingerprint
        .unwrap_or(recorded_fingerprint);
    StagePayloadComparisonConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| default_stage.stage_key()),
        recorded_fingerprint,
        presented_fingerprint,
        recorded_deduplication: overrides.recorded_deduplication.unwrap_or(None),
        presented_deduplication: overrides.presented_deduplication.unwrap_or(None),
    }
}

/// Builds a valid [`StagePayloadComparison`] via [`StagePayloadComparison::try_new`].
#[must_use]
pub fn build_stage_payload_comparison(
    overrides: StagePayloadComparisonOverrides,
) -> StagePayloadComparison {
    StagePayloadComparison::try_new(build_stage_payload_comparison_constructor_params(overrides))
        .expect("built StagePayloadComparisonConstructorParams carry valid stage scope")
}

/// Optional field overrides for [`build_stage_payload_mismatch_witness_constructor_params`] and [`build_stage_payload_mismatch_witness`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagePayloadMismatchWitnessConstructorParamsOverrides {
    /// Optional replacement [`NamespacedStageKey`].
    pub stage_key: Option<NamespacedStageKey>,
    /// Optional replacement `recorded_fingerprint`.
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `presented_fingerprint`.
    pub presented_fingerprint: Option<InputFingerprint>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` recorded deduplication.
    pub recorded_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` presented deduplication.
    pub presented_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
}

/// Alias for [`StagePayloadMismatchWitnessConstructorParamsOverrides`].
pub type StagePayloadMismatchWitnessOverrides =
    StagePayloadMismatchWitnessConstructorParamsOverrides;

/// Builds a valid [`StagePayloadMismatchWitnessConstructorParams`] with divergent payload state by default.
#[must_use]
pub fn build_stage_payload_mismatch_witness_constructor_params(
    overrides: StagePayloadMismatchWitnessConstructorParamsOverrides,
) -> StagePayloadMismatchWitnessConstructorParams {
    let recorded_fingerprint = overrides
        .recorded_fingerprint
        .unwrap_or_else(|| build_input_fingerprint(Default::default()));
    let presented_fingerprint = overrides
        .presented_fingerprint
        .unwrap_or_else(|| distinct_fingerprint(recorded_fingerprint));
    StagePayloadMismatchWitnessConstructorParams {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_namespaced_stage_key(Default::default())),
        recorded_fingerprint,
        presented_fingerprint,
        recorded_deduplication: overrides.recorded_deduplication.unwrap_or(None),
        presented_deduplication: overrides.presented_deduplication.unwrap_or(None),
    }
}

/// Builds a valid [`StagePayloadMismatchWitness`] via [`StagePayloadMismatchWitness::try_new`].
#[must_use]
pub fn build_stage_payload_mismatch_witness(
    overrides: StagePayloadMismatchWitnessOverrides,
) -> StagePayloadMismatchWitness {
    StagePayloadMismatchWitness::try_new(build_stage_payload_mismatch_witness_constructor_params(
        overrides,
    ))
    .expect("built StagePayloadMismatchWitnessConstructorParams carry divergent payload digests")
}

/// Optional field overrides for [`build_custody_eligible_protocol_product`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyEligibleProtocolProductOverrides {
    /// Optional protocol-product [`SingleUseCustodySlotForm`] (`RawWrapper` maps to `IssuanceSecret` fallback).
    pub slot_form: Option<SingleUseCustodySlotForm>,
    /// Optional explicit move-only [`CustodyEligibleProtocolProduct`].
    pub product: Option<CustodyEligibleProtocolProduct>,
}

/// Builds a valid move-only [`CustodyEligibleProtocolProduct`].
#[must_use]
pub fn build_custody_eligible_protocol_product(
    overrides: CustodyEligibleProtocolProductOverrides,
) -> CustodyEligibleProtocolProduct {
    if let Some(product) = overrides.product {
        return product;
    }
    match overrides.slot_form {
        Some(SingleUseCustodySlotForm::DeploymentAllocation(form)) => {
            CustodyEligibleProtocolProduct::DeploymentAllocation(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            ))
        }
        Some(SingleUseCustodySlotForm::IssuanceSecret(form)) => {
            CustodyEligibleProtocolProduct::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            ))
        }
        Some(SingleUseCustodySlotForm::SignedIntent(form)) => {
            CustodyEligibleProtocolProduct::SignedIntent(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            ))
        }
        Some(SingleUseCustodySlotForm::ClaimVoucher(form)) => {
            CustodyEligibleProtocolProduct::ClaimVoucher(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            ))
        }
        Some(SingleUseCustodySlotForm::RawWrapper(_)) | None => {
            CustodyEligibleProtocolProduct::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                    view: None,
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_protocol_product_custody_slot_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProtocolProductCustodySlotParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement move-only [`CustodyEligibleProtocolProduct`].
    pub product: Option<CustodyEligibleProtocolProduct>,
}

/// Builds a valid move-only [`ProtocolProductCustodySlotParams`].
#[must_use]
pub fn build_protocol_product_custody_slot_params(
    overrides: ProtocolProductCustodySlotParamsOverrides,
) -> ProtocolProductCustodySlotParams {
    ProtocolProductCustodySlotParams {
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        product: overrides
            .product
            .unwrap_or_else(|| build_custody_eligible_protocol_product(Default::default())),
    }
}
