//! Validated [`BaseEndpointProbeError`] and [`BaseEndpointProbeSnapshot`] constructors, accessors, and consensus-key projection for [`super`].

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU64;

use chain_port::declaration::{
    BaseRecipientArchiveEnvelopeForm, DistinctBaseContractPair,
    DistinctBaseContractPairConstructorParams,
};
use chain_port::error::{
    ServiceDeclarationRefusal, ValidInvalidContractBinding, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams,
};
use chain_port::ledger_views::{
    BaseCatalogPricingPolicy, BaseSettlementReference, ChainIdentifier,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
    PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::settings::{BaseEndpointRole, HttpsRpcEndpointUrl};

use super::interface::{
    BaseCapabilityConsensusKey, BaseEndpointProbeError, BaseEndpointProbeErrorConstructorParams,
    BaseEndpointProbeErrorReturn, BaseEndpointProbeFailureKind, BaseEndpointProbeSnapshot,
    BaseEndpointProbeSnapshotConstructorParams, BaseEndpointProbeSnapshotReturn,
    BaseProbeDomainAdmissionError, ValidatedBaseEndpointProbeSnapshotParams,
};

const MIN_HTTP_STATUS_CODE: u16 = 100_u16;
const MAX_HTTP_STATUS_CODE: u16 = 599_u16;

impl BaseEndpointProbeError {
    /// Validates optional HTTP status code (`100..=599` when `Some`) and constructs a secret-free [`BaseEndpointProbeError`].
    pub fn try_new(
        params: BaseEndpointProbeErrorConstructorParams,
    ) -> BaseEndpointProbeErrorReturn {
        if let Some(status_code) = params.http_status_code
            && !(MIN_HTTP_STATUS_CODE..=MAX_HTTP_STATUS_CODE).contains(&status_code)
        {
            return Err(BaseProbeDomainAdmissionError::InvalidHttpStatusCode { status_code });
        }
        Ok(Self {
            failure_kind: params.failure_kind,
            http_status_code: params.http_status_code,
        })
    }

    /// Infallibly constructs a [`BaseEndpointProbeError`] with `http_status_code: None`.
    #[must_use]
    pub const fn from_kind(kind: BaseEndpointProbeFailureKind) -> Self {
        Self {
            failure_kind: kind,
            http_status_code: None,
        }
    }

    /// Returns the closed probe failure classification.
    #[must_use]
    pub const fn failure_kind(self) -> BaseEndpointProbeFailureKind {
        self.failure_kind
    }

    /// Returns the optional validated HTTP status code (`100..=599`).
    #[must_use]
    pub const fn http_status_code(self) -> Option<u16> {
        self.http_status_code
    }
}

impl fmt::Display for BaseEndpointProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.http_status_code {
            Some(status_code) => write!(
                f,
                "Base endpoint probe failed ({}, HTTP {status_code})",
                self.failure_kind.name()
            ),
            None => write!(
                f,
                "Base endpoint probe failed ({})",
                self.failure_kind.name()
            ),
        }
    }
}

impl std::error::Error for BaseEndpointProbeError {}

impl BaseEndpointProbeSnapshot {
    /// Validates `QuorumRpc` endpoint role, non-zero `observed_chain_id`, and distinct `20`-byte `Registry`/`AdapterRegistry` addresses (`R-14`).
    #[allow(clippy::result_large_err)]
    pub fn try_new(
        params: BaseEndpointProbeSnapshotConstructorParams,
    ) -> BaseEndpointProbeSnapshotReturn {
        if params.endpoint.role() != BaseEndpointRole::QuorumRpc {
            return Err(ServiceDeclarationRefusal::from_valid(
                ValidServiceDeclarationRefusalParams {
                    failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                        release_form: None,
                        hash_card_form: None,
                        declaration_error: None,
                    },
                    member_source: None,
                },
            ));
        }
        let Some(observed_chain_id) = NonZeroU64::new(params.observed_chain_id) else {
            return Err(ServiceDeclarationRefusal::from_valid(
                ValidServiceDeclarationRefusalParams {
                    failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                        expected_chain: ChainIdentifier::Base,
                        observed_chain_id: Some(0),
                    },
                    member_source: None,
                },
            ));
        };
        let registry_form = params.registry_contract.form_descriptor();
        let adapter_form = params.adapter_registry_contract.form_descriptor();
        let registry_for_err = params.registry_contract.clone();
        let contracts =
            match DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
                registry_contract: params.registry_contract,
                adapter_registry_contract: params.adapter_registry_contract,
            }) {
                Ok(pair) => pair,
                Err(_) => {
                    let binding = if registry_form == PrincipalIdFormDescriptor::EvmBytes20
                        && adapter_form == PrincipalIdFormDescriptor::EvmBytes20
                    {
                        ValidInvalidContractBinding::RejectedPrincipal {
                            contract_principal: registry_for_err,
                        }
                    } else {
                        ValidInvalidContractBinding::UnconfiguredSlot {
                            chain_identifier: ChainIdentifier::Base,
                        }
                    };
                    return Err(ServiceDeclarationRefusal::from_valid(
                        ValidServiceDeclarationRefusalParams {
                            failure: ValidServiceDeclarationFailure::ContractBindingInvalid(
                                binding,
                            ),
                            member_source: None,
                        },
                    ));
                }
            };
        Ok(Self::from_validated(
            ValidatedBaseEndpointProbeSnapshotParams {
                endpoint: params.endpoint,
                observed_chain_id,
                observed_head_reference: params.observed_head_reference,
                contracts,
                admitted_pricing_policies: params.admitted_pricing_policies,
                confidential_paid_catalogs_disabled: params.confidential_paid_catalogs_disabled,
                admitted_content_terms_forms: params.admitted_content_terms_forms,
                requires_mandatory_content_terms: params.requires_mandatory_content_terms,
                requires_day_one_pq_key_commitment: params.requires_day_one_pq_key_commitment,
                requires_mldsa87_rotation_self_signature: params
                    .requires_mldsa87_rotation_self_signature,
                rip7212_p256_attestation_verifier_enabled: params
                    .rip7212_p256_attestation_verifier_enabled,
                direct_entitlement_transfer_and_approval_disabled: params
                    .direct_entitlement_transfer_and_approval_disabled,
                reentrancy_and_envelope_recording_enforced: params
                    .reentrancy_and_envelope_recording_enforced,
                dynamic_unbounded_supply_enabled: params.dynamic_unbounded_supply_enabled,
                state_locked_deployment_id_allocation_enabled: params
                    .state_locked_deployment_id_allocation_enabled,
                admitted_verifier_forms: params.admitted_verifier_forms,
                admitted_payment_asset_forms: params.admitted_payment_asset_forms,
                admitted_archive_envelope_forms: params.admitted_archive_envelope_forms,
                observed_tls_profile_form: params.observed_tls_profile_form,
            },
        ))
    }

    /// Infallibly constructs a [`BaseEndpointProbeSnapshot`] from pre-validated typed components with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedBaseEndpointProbeSnapshotParams) -> Self {
        let registry_contract = params.contracts.registry_contract().clone();
        let adapter_registry_contract = params.contracts.adapter_registry_contract().clone();
        Self {
            endpoint: params.endpoint,
            observed_chain_id: params.observed_chain_id.get(),
            observed_head_reference: params.observed_head_reference,
            registry_contract,
            adapter_registry_contract,
            admitted_pricing_policies: params.admitted_pricing_policies,
            confidential_paid_catalogs_disabled: params.confidential_paid_catalogs_disabled,
            admitted_content_terms_forms: params.admitted_content_terms_forms,
            requires_mandatory_content_terms: params.requires_mandatory_content_terms,
            requires_day_one_pq_key_commitment: params.requires_day_one_pq_key_commitment,
            requires_mldsa87_rotation_self_signature: params
                .requires_mldsa87_rotation_self_signature,
            rip7212_p256_attestation_verifier_enabled: params
                .rip7212_p256_attestation_verifier_enabled,
            direct_entitlement_transfer_and_approval_disabled: params
                .direct_entitlement_transfer_and_approval_disabled,
            reentrancy_and_envelope_recording_enforced: params
                .reentrancy_and_envelope_recording_enforced,
            dynamic_unbounded_supply_enabled: params.dynamic_unbounded_supply_enabled,
            state_locked_deployment_id_allocation_enabled: params
                .state_locked_deployment_id_allocation_enabled,
            admitted_verifier_forms: params.admitted_verifier_forms,
            admitted_payment_asset_forms: params.admitted_payment_asset_forms,
            admitted_archive_envelope_forms: params.admitted_archive_envelope_forms,
            observed_tls_profile_form: params.observed_tls_profile_form,
        }
    }

    /// Projects the endpoint-independent [`BaseCapabilityConsensusKey`] compared across `2-of-3` quorum endpoints.
    #[must_use]
    pub fn capability_consensus_key(&self) -> BaseCapabilityConsensusKey {
        BaseCapabilityConsensusKey {
            observed_chain_id: self.observed_chain_id,
            registry_contract: self.registry_contract.clone(),
            adapter_registry_contract: self.adapter_registry_contract.clone(),
            admitted_pricing_policies: self.admitted_pricing_policies.clone(),
            confidential_paid_catalogs_disabled: self.confidential_paid_catalogs_disabled,
            admitted_content_terms_forms: self.admitted_content_terms_forms.clone(),
            requires_mandatory_content_terms: self.requires_mandatory_content_terms,
            requires_day_one_pq_key_commitment: self.requires_day_one_pq_key_commitment,
            requires_mldsa87_rotation_self_signature: self.requires_mldsa87_rotation_self_signature,
            rip7212_p256_attestation_verifier_enabled: self
                .rip7212_p256_attestation_verifier_enabled,
            direct_entitlement_transfer_and_approval_disabled: self
                .direct_entitlement_transfer_and_approval_disabled,
            reentrancy_and_envelope_recording_enforced: self
                .reentrancy_and_envelope_recording_enforced,
            dynamic_unbounded_supply_enabled: self.dynamic_unbounded_supply_enabled,
            state_locked_deployment_id_allocation_enabled: self
                .state_locked_deployment_id_allocation_enabled,
            admitted_verifier_forms: self.admitted_verifier_forms.clone(),
            admitted_payment_asset_forms: self.admitted_payment_asset_forms.clone(),
            admitted_archive_envelope_forms: self.admitted_archive_envelope_forms.clone(),
            observed_tls_profile_form: self.observed_tls_profile_form,
        }
    }

    /// Borrows the probed HTTPS quorum RPC endpoint URL.
    #[must_use]
    pub const fn endpoint(&self) -> &HttpsRpcEndpointUrl {
        &self.endpoint
    }

    /// Returns the observed numeric `eip155` chain ID.
    #[must_use]
    pub const fn observed_chain_id(&self) -> u64 {
        self.observed_chain_id
    }

    /// Borrows the observed `Base` head settlement reference.
    #[must_use]
    pub const fn observed_head_reference(&self) -> &BaseSettlementReference {
        &self.observed_head_reference
    }

    /// Borrows the observed `20`-byte `Registry` contract principal (`R-14`).
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Borrows the observed `20`-byte `AdapterRegistry` contract principal (`R-14`).
    #[must_use]
    pub const fn adapter_registry_contract(&self) -> &PrincipalId {
        &self.adapter_registry_contract
    }

    /// Borrows the observed admitted `Base` catalog pricing policies (`LC-03`, `S23`).
    #[must_use]
    pub const fn admitted_pricing_policies(&self) -> &BTreeSet<BaseCatalogPricingPolicy> {
        &self.admitted_pricing_policies
    }

    /// Whether confidential paid catalogs are disabled (`LC-03`, `S23`).
    #[must_use]
    pub const fn confidential_paid_catalogs_disabled(&self) -> bool {
        self.confidential_paid_catalogs_disabled
    }

    /// Borrows the observed admitted `LI-01` content-terms form descriptors (`LI-01`).
    #[must_use]
    pub const fn admitted_content_terms_forms(&self) -> &BTreeSet<ContentTermsFormDescriptor> {
        &self.admitted_content_terms_forms
    }

    /// Whether mandatory `LI-01` content terms are enforced (`LI-01`).
    #[must_use]
    pub const fn requires_mandatory_content_terms(&self) -> bool {
        self.requires_mandatory_content_terms
    }

    /// Whether Day-1 `bytes64` `pq_key_commitment` is enforced (`LC-01`, `X33@v2`).
    #[must_use]
    pub const fn requires_day_one_pq_key_commitment(&self) -> bool {
        self.requires_day_one_pq_key_commitment
    }

    /// Whether `ML-DSA-87` rotation self-signature guard is enforced (`LC-01`, `X33@v2`).
    #[must_use]
    pub const fn requires_mldsa87_rotation_self_signature(&self) -> bool {
        self.requires_mldsa87_rotation_self_signature
    }

    /// Whether `RIP-7212` `P-256` attestation verification is enabled (`LC08`).
    #[must_use]
    pub const fn rip7212_p256_attestation_verifier_enabled(&self) -> bool {
        self.rip7212_p256_attestation_verifier_enabled
    }

    /// Whether direct entitlement transfer and approval are disabled (`LC-11`).
    #[must_use]
    pub const fn direct_entitlement_transfer_and_approval_disabled(&self) -> bool {
        self.direct_entitlement_transfer_and_approval_disabled
    }

    /// Whether post-final-state reentrancy and `E_n` recording are enforced (`LC-11`).
    #[must_use]
    pub const fn reentrancy_and_envelope_recording_enforced(&self) -> bool {
        self.reentrancy_and_envelope_recording_enforced
    }

    /// Whether dynamic unbounded supply is enabled (`R10`).
    #[must_use]
    pub const fn dynamic_unbounded_supply_enabled(&self) -> bool {
        self.dynamic_unbounded_supply_enabled
    }

    /// Whether state-locked `deployment_id` allocation is enabled (`FF-04`).
    #[must_use]
    pub const fn state_locked_deployment_id_allocation_enabled(&self) -> bool {
        self.state_locked_deployment_id_allocation_enabled
    }

    /// Borrows the observed admitted delivery-proof verifier forms.
    #[must_use]
    pub const fn admitted_verifier_forms(&self) -> &BTreeSet<VerifierForm> {
        &self.admitted_verifier_forms
    }

    /// Borrows the observed admitted payment-asset forms.
    #[must_use]
    pub const fn admitted_payment_asset_forms(&self) -> &BTreeSet<PaymentAssetIdFormDescriptor> {
        &self.admitted_payment_asset_forms
    }

    /// Borrows the observed admitted recipient-delivery archive `E_n` envelope forms.
    #[must_use]
    pub const fn admitted_archive_envelope_forms(
        &self,
    ) -> &BTreeSet<BaseRecipientArchiveEnvelopeForm> {
        &self.admitted_archive_envelope_forms
    }

    /// Returns the observed `XA-11@v2` TLS 1.3 profile form descriptor.
    #[must_use]
    pub const fn observed_tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor {
        self.observed_tls_profile_form
    }
}
