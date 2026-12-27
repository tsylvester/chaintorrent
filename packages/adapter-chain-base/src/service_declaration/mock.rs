//! Reusable `test-support` `Overrides` structs and `build_*` builders for endpoint probe errors, probe parameters/payloads, and probe snapshots in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use chain_port::declaration::{
    BaseRecipientArchiveEnvelopeForm, DistinctBaseContractPair, DistinctBaseContractPairOverrides,
    build_distinct_base_contract_pair,
};
use chain_port::ledger_views::{
    BaseCatalogPricingPolicy, BaseSettlementReference, BaseSettlementReferenceOverrides,
    build_base_settlement_reference,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParamsOverrides, build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, build_tls_profile_descriptor,
};

use crate::settings::{
    BASE_MAINNET_CHAIN_ID, BaseEndpointRole, DEFAULT_CALL_DEADLINE_MILLIS, HttpsRpcEndpointUrl,
    HttpsRpcEndpointUrlConstructorParamsOverrides, build_https_rpc_endpoint_url,
};

use super::interface::{
    BaseEndpointProbeError, BaseEndpointProbeErrorConstructorParams, BaseEndpointProbeFailureKind,
    BaseEndpointProbeParams, BaseEndpointProbePayload, BaseEndpointProbeSnapshot,
    BaseEndpointProbeSnapshotConstructorParams, ValidatedBaseEndpointProbeSnapshotParams,
};

const DEFAULT_OBSERVED_NOW_UNIX_SECONDS: u64 = 1_700_000_060;
pub(super) const DEFAULT_QUORUM_URL_1: &str = "https://base-rpc-1.example.invalid";
pub(super) const DEFAULT_QUORUM_URL_2: &str = "https://base-rpc-2.example.invalid";
pub(super) const DEFAULT_QUORUM_URL_3: &str = "https://base-rpc-3.example.invalid";

fn default_pricing_policies() -> BTreeSet<BaseCatalogPricingPolicy> {
    BTreeSet::from([BaseCatalogPricingPolicy::PublicPlaintextZeroPrice])
}

fn default_content_terms_forms() -> BTreeSet<ContentTermsFormDescriptor> {
    BTreeSet::from([ContentTermsFormDescriptor::RightsHolder])
}

fn default_verifier_forms() -> BTreeSet<VerifierForm> {
    BTreeSet::from([VerifierForm::Lnp22VeCat5RegimeB])
}

fn default_payment_asset_forms() -> BTreeSet<PaymentAssetIdFormDescriptor> {
    BTreeSet::from([PaymentAssetIdFormDescriptor::Caip19Native])
}

fn default_archive_envelope_forms() -> BTreeSet<BaseRecipientArchiveEnvelopeForm> {
    BTreeSet::from([BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe])
}

/// Optional field overrides for [`build_base_endpoint_probe_error_constructor_params`] and [`build_base_endpoint_probe_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseEndpointProbeErrorConstructorParamsOverrides {
    /// Optional replacement [`BaseEndpointProbeFailureKind`].
    pub failure_kind: Option<BaseEndpointProbeFailureKind>,
    /// Optional replacement `http_status_code`.
    pub http_status_code: Option<Option<u16>>,
}

/// Builds valid [`BaseEndpointProbeErrorConstructorParams`].
#[must_use]
pub const fn build_base_endpoint_probe_error_constructor_params(
    overrides: BaseEndpointProbeErrorConstructorParamsOverrides,
) -> BaseEndpointProbeErrorConstructorParams {
    BaseEndpointProbeErrorConstructorParams {
        failure_kind: match overrides.failure_kind {
            Some(kind) => kind,
            None => BaseEndpointProbeFailureKind::Unreachable,
        },
        http_status_code: match overrides.http_status_code {
            Some(code) => code,
            None => Some(503_u16),
        },
    }
}

/// Builds a validated [`BaseEndpointProbeError`].
#[must_use]
pub fn build_base_endpoint_probe_error(
    overrides: BaseEndpointProbeErrorConstructorParamsOverrides,
) -> BaseEndpointProbeError {
    BaseEndpointProbeError::try_new(build_base_endpoint_probe_error_constructor_params(
        overrides,
    ))
    .expect("built BaseEndpointProbeErrorConstructorParams satisfy probe error invariants")
}

/// Optional field overrides for [`build_base_endpoint_probe_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseEndpointProbeParamsOverrides {
    /// Optional replacement `endpoint`.
    pub endpoint: Option<HttpsRpcEndpointUrl>,
    /// Optional replacement `expected_caip2_chain_id`.
    pub expected_caip2_chain_id: Option<Eip155Caip2ChainId>,
    /// Optional replacement `contracts`.
    pub contracts: Option<DistinctBaseContractPair>,
    /// Optional replacement `expected_tls_profile_form`.
    pub expected_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement `target_minimum_tier`.
    pub target_minimum_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`BaseEndpointProbeParams`].
#[must_use]
pub fn build_base_endpoint_probe_params(
    overrides: BaseEndpointProbeParamsOverrides,
) -> BaseEndpointProbeParams {
    BaseEndpointProbeParams {
        endpoint: overrides.endpoint.unwrap_or_else(|| {
            build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                role: Some(BaseEndpointRole::QuorumRpc),
                url: Some(DEFAULT_QUORUM_URL_1.to_owned()),
            })
        }),
        expected_caip2_chain_id: overrides.expected_caip2_chain_id.unwrap_or_else(|| {
            build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
                chain_id: Some(BASE_MAINNET_CHAIN_ID),
            })
        }),
        contracts: overrides.contracts.unwrap_or_else(|| {
            build_distinct_base_contract_pair(DistinctBaseContractPairOverrides::default())
        }),
        expected_tls_profile_form: overrides
            .expected_tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        target_minimum_tier: overrides
            .target_minimum_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_base_endpoint_probe_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseEndpointProbePayloadOverrides {
    /// Optional replacement `active_tls_profile`.
    pub active_tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement `observed_now_unix_seconds`.
    pub observed_now_unix_seconds: Option<u64>,
}

/// Builds valid [`BaseEndpointProbePayload`].
#[must_use]
pub fn build_base_endpoint_probe_payload(
    overrides: BaseEndpointProbePayloadOverrides,
) -> BaseEndpointProbePayload {
    BaseEndpointProbePayload {
        active_tls_profile: overrides.active_tls_profile.unwrap_or_else(|| {
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default())
        }),
        observed_now_unix_seconds: overrides
            .observed_now_unix_seconds
            .unwrap_or(DEFAULT_OBSERVED_NOW_UNIX_SECONDS),
    }
}

/// Optional field overrides for [`build_base_endpoint_probe_snapshot_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseEndpointProbeSnapshotConstructorParamsOverrides {
    /// Optional replacement `endpoint`.
    pub endpoint: Option<HttpsRpcEndpointUrl>,
    /// Optional replacement `observed_chain_id`.
    pub observed_chain_id: Option<u64>,
    /// Optional replacement `observed_head_reference`.
    pub observed_head_reference: Option<BaseSettlementReference>,
    /// Optional replacement `registry_contract`.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement `adapter_registry_contract`.
    pub adapter_registry_contract: Option<PrincipalId>,
    /// Optional replacement `admitted_pricing_policies`.
    pub admitted_pricing_policies: Option<BTreeSet<BaseCatalogPricingPolicy>>,
    /// Optional replacement `confidential_paid_catalogs_disabled`.
    pub confidential_paid_catalogs_disabled: Option<bool>,
    /// Optional replacement `admitted_content_terms_forms`.
    pub admitted_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    /// Optional replacement `requires_mandatory_content_terms`.
    pub requires_mandatory_content_terms: Option<bool>,
    /// Optional replacement `requires_day_one_pq_key_commitment`.
    pub requires_day_one_pq_key_commitment: Option<bool>,
    /// Optional replacement `requires_mldsa87_rotation_self_signature`.
    pub requires_mldsa87_rotation_self_signature: Option<bool>,
    /// Optional replacement `rip7212_p256_attestation_verifier_enabled`.
    pub rip7212_p256_attestation_verifier_enabled: Option<bool>,
    /// Optional replacement `direct_entitlement_transfer_and_approval_disabled`.
    pub direct_entitlement_transfer_and_approval_disabled: Option<bool>,
    /// Optional replacement `reentrancy_and_envelope_recording_enforced`.
    pub reentrancy_and_envelope_recording_enforced: Option<bool>,
    /// Optional replacement `dynamic_unbounded_supply_enabled`.
    pub dynamic_unbounded_supply_enabled: Option<bool>,
    /// Optional replacement `state_locked_deployment_id_allocation_enabled`.
    pub state_locked_deployment_id_allocation_enabled: Option<bool>,
    /// Optional replacement `admitted_verifier_forms`.
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    /// Optional replacement `admitted_payment_asset_forms`.
    pub admitted_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    /// Optional replacement `admitted_archive_envelope_forms`.
    pub admitted_archive_envelope_forms: Option<BTreeSet<BaseRecipientArchiveEnvelopeForm>>,
    /// Optional replacement `observed_tls_profile_form`.
    pub observed_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
}

/// Builds valid [`BaseEndpointProbeSnapshotConstructorParams`] aligned with Stage-1 `Base` defaults.
#[must_use]
pub fn build_base_endpoint_probe_snapshot_constructor_params(
    overrides: BaseEndpointProbeSnapshotConstructorParamsOverrides,
) -> BaseEndpointProbeSnapshotConstructorParams {
    let default_contracts =
        build_distinct_base_contract_pair(DistinctBaseContractPairOverrides::default());
    BaseEndpointProbeSnapshotConstructorParams {
        endpoint: overrides.endpoint.unwrap_or_else(|| {
            build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                role: Some(BaseEndpointRole::QuorumRpc),
                url: Some(DEFAULT_QUORUM_URL_1.to_owned()),
            })
        }),
        observed_chain_id: overrides.observed_chain_id.unwrap_or(BASE_MAINNET_CHAIN_ID),
        observed_head_reference: overrides.observed_head_reference.unwrap_or_else(|| {
            build_base_settlement_reference(BaseSettlementReferenceOverrides::default())
        }),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| default_contracts.registry_contract().clone()),
        adapter_registry_contract: overrides
            .adapter_registry_contract
            .unwrap_or_else(|| default_contracts.adapter_registry_contract().clone()),
        admitted_pricing_policies: overrides
            .admitted_pricing_policies
            .unwrap_or_else(default_pricing_policies),
        confidential_paid_catalogs_disabled: overrides
            .confidential_paid_catalogs_disabled
            .unwrap_or(true),
        admitted_content_terms_forms: overrides
            .admitted_content_terms_forms
            .unwrap_or_else(default_content_terms_forms),
        requires_mandatory_content_terms: overrides
            .requires_mandatory_content_terms
            .unwrap_or(true),
        requires_day_one_pq_key_commitment: overrides
            .requires_day_one_pq_key_commitment
            .unwrap_or(true),
        requires_mldsa87_rotation_self_signature: overrides
            .requires_mldsa87_rotation_self_signature
            .unwrap_or(true),
        rip7212_p256_attestation_verifier_enabled: overrides
            .rip7212_p256_attestation_verifier_enabled
            .unwrap_or(true),
        direct_entitlement_transfer_and_approval_disabled: overrides
            .direct_entitlement_transfer_and_approval_disabled
            .unwrap_or(true),
        reentrancy_and_envelope_recording_enforced: overrides
            .reentrancy_and_envelope_recording_enforced
            .unwrap_or(true),
        dynamic_unbounded_supply_enabled: overrides
            .dynamic_unbounded_supply_enabled
            .unwrap_or(true),
        state_locked_deployment_id_allocation_enabled: overrides
            .state_locked_deployment_id_allocation_enabled
            .unwrap_or(true),
        admitted_verifier_forms: overrides
            .admitted_verifier_forms
            .unwrap_or_else(default_verifier_forms),
        admitted_payment_asset_forms: overrides
            .admitted_payment_asset_forms
            .unwrap_or_else(default_payment_asset_forms),
        admitted_archive_envelope_forms: overrides
            .admitted_archive_envelope_forms
            .unwrap_or_else(default_archive_envelope_forms),
        observed_tls_profile_form: overrides
            .observed_tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
    }
}

/// Optional field overrides for [`build_validated_base_endpoint_probe_snapshot_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedBaseEndpointProbeSnapshotParamsOverrides {
    /// Optional replacement `endpoint`.
    pub endpoint: Option<HttpsRpcEndpointUrl>,
    /// Optional replacement `observed_chain_id`.
    pub observed_chain_id: Option<NonZeroU64>,
    /// Optional replacement `observed_head_reference`.
    pub observed_head_reference: Option<BaseSettlementReference>,
    /// Optional replacement `contracts`.
    pub contracts: Option<DistinctBaseContractPair>,
    /// Optional replacement `admitted_pricing_policies`.
    pub admitted_pricing_policies: Option<BTreeSet<BaseCatalogPricingPolicy>>,
    /// Optional replacement `confidential_paid_catalogs_disabled`.
    pub confidential_paid_catalogs_disabled: Option<bool>,
    /// Optional replacement `admitted_content_terms_forms`.
    pub admitted_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    /// Optional replacement `requires_mandatory_content_terms`.
    pub requires_mandatory_content_terms: Option<bool>,
    /// Optional replacement `requires_day_one_pq_key_commitment`.
    pub requires_day_one_pq_key_commitment: Option<bool>,
    /// Optional replacement `requires_mldsa87_rotation_self_signature`.
    pub requires_mldsa87_rotation_self_signature: Option<bool>,
    /// Optional replacement `rip7212_p256_attestation_verifier_enabled`.
    pub rip7212_p256_attestation_verifier_enabled: Option<bool>,
    /// Optional replacement `direct_entitlement_transfer_and_approval_disabled`.
    pub direct_entitlement_transfer_and_approval_disabled: Option<bool>,
    /// Optional replacement `reentrancy_and_envelope_recording_enforced`.
    pub reentrancy_and_envelope_recording_enforced: Option<bool>,
    /// Optional replacement `dynamic_unbounded_supply_enabled`.
    pub dynamic_unbounded_supply_enabled: Option<bool>,
    /// Optional replacement `state_locked_deployment_id_allocation_enabled`.
    pub state_locked_deployment_id_allocation_enabled: Option<bool>,
    /// Optional replacement `admitted_verifier_forms`.
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    /// Optional replacement `admitted_payment_asset_forms`.
    pub admitted_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    /// Optional replacement `admitted_archive_envelope_forms`.
    pub admitted_archive_envelope_forms: Option<BTreeSet<BaseRecipientArchiveEnvelopeForm>>,
    /// Optional replacement `observed_tls_profile_form`.
    pub observed_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
}

/// Builds valid [`ValidatedBaseEndpointProbeSnapshotParams`].
#[must_use]
pub fn build_validated_base_endpoint_probe_snapshot_params(
    overrides: ValidatedBaseEndpointProbeSnapshotParamsOverrides,
) -> ValidatedBaseEndpointProbeSnapshotParams {
    ValidatedBaseEndpointProbeSnapshotParams {
        endpoint: overrides.endpoint.unwrap_or_else(|| {
            build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                role: Some(BaseEndpointRole::QuorumRpc),
                url: Some(DEFAULT_QUORUM_URL_1.to_owned()),
            })
        }),
        observed_chain_id: overrides.observed_chain_id.unwrap_or_else(|| {
            NonZeroU64::new(BASE_MAINNET_CHAIN_ID).expect("BASE_MAINNET_CHAIN_ID is non-zero")
        }),
        observed_head_reference: overrides.observed_head_reference.unwrap_or_else(|| {
            build_base_settlement_reference(BaseSettlementReferenceOverrides::default())
        }),
        contracts: overrides.contracts.unwrap_or_else(|| {
            build_distinct_base_contract_pair(DistinctBaseContractPairOverrides::default())
        }),
        admitted_pricing_policies: overrides
            .admitted_pricing_policies
            .unwrap_or_else(default_pricing_policies),
        confidential_paid_catalogs_disabled: overrides
            .confidential_paid_catalogs_disabled
            .unwrap_or(true),
        admitted_content_terms_forms: overrides
            .admitted_content_terms_forms
            .unwrap_or_else(default_content_terms_forms),
        requires_mandatory_content_terms: overrides
            .requires_mandatory_content_terms
            .unwrap_or(true),
        requires_day_one_pq_key_commitment: overrides
            .requires_day_one_pq_key_commitment
            .unwrap_or(true),
        requires_mldsa87_rotation_self_signature: overrides
            .requires_mldsa87_rotation_self_signature
            .unwrap_or(true),
        rip7212_p256_attestation_verifier_enabled: overrides
            .rip7212_p256_attestation_verifier_enabled
            .unwrap_or(true),
        direct_entitlement_transfer_and_approval_disabled: overrides
            .direct_entitlement_transfer_and_approval_disabled
            .unwrap_or(true),
        reentrancy_and_envelope_recording_enforced: overrides
            .reentrancy_and_envelope_recording_enforced
            .unwrap_or(true),
        dynamic_unbounded_supply_enabled: overrides
            .dynamic_unbounded_supply_enabled
            .unwrap_or(true),
        state_locked_deployment_id_allocation_enabled: overrides
            .state_locked_deployment_id_allocation_enabled
            .unwrap_or(true),
        admitted_verifier_forms: overrides
            .admitted_verifier_forms
            .unwrap_or_else(default_verifier_forms),
        admitted_payment_asset_forms: overrides
            .admitted_payment_asset_forms
            .unwrap_or_else(default_payment_asset_forms),
        admitted_archive_envelope_forms: overrides
            .admitted_archive_envelope_forms
            .unwrap_or_else(default_archive_envelope_forms),
        observed_tls_profile_form: overrides
            .observed_tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
    }
}

/// Optional field overrides for [`build_base_endpoint_probe_snapshot`].
pub type BaseEndpointProbeSnapshotOverrides = BaseEndpointProbeSnapshotConstructorParamsOverrides;

/// Builds a validated [`BaseEndpointProbeSnapshot`] via [`BaseEndpointProbeSnapshot::try_new`].
#[must_use]
pub fn build_base_endpoint_probe_snapshot(
    overrides: BaseEndpointProbeSnapshotOverrides,
) -> BaseEndpointProbeSnapshot {
    BaseEndpointProbeSnapshot::try_new(build_base_endpoint_probe_snapshot_constructor_params(
        overrides,
    ))
    .expect("built BaseEndpointProbeSnapshotConstructorParams satisfy snapshot invariants")
}
