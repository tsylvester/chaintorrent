//! Reusable `test-support` builders for network contract bindings, `Q17g` pairing policies, and `LC-03` publisher issuance policies in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
use pairing_stage_port::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingStageIdentifier,
};
use payment_port::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides, PaymentFundingMode,
    PaymentIdentifier, build_checked_payment_amount,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PaymentAssetId, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdView, PaymentAssetKindIdentifier, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_payment_asset_id, build_principal_id,
};

use crate::declaration::ChainNetworkProfileIdentifier;

use super::interface::{
    PublisherCatalogDisclosureKind, SingleNetworkContractBindingParams,
    ValidatedDevicePairingPolicy, ValidatedDevicePairingPolicyConstructorParams,
    ValidatedDevicePairingPolicySpecParams, ValidatedNetworkContractBinding,
    ValidatedNetworkContractBindingConstructorParams, ValidatedNetworkContractBindings,
    ValidatedNetworkContractBindingsConstructorParams, ValidatedPairingAntiGrindingPair,
    ValidatedPricedPaymentBinding, ValidatedPricedPaymentBindingConstructorParams,
    ValidatedPublisherIssuancePolicy, ValidatedPublisherIssuancePolicyConstructorParams,
    ValidatedPublisherIssuanceSpec, ValidatedPublisherIssuanceSpecParams,
};

fn build_contract_principal_for_form(form: PrincipalIdFormDescriptor, fill: u8) -> PrincipalId {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [fill; BYTES64_IDENTIFIER_BYTES],
            })
        }
    };
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

/// Optional field overrides for [`build_validated_network_contract_binding_constructor_params`] and [`build_validated_network_contract_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedNetworkContractBindingConstructorParamsOverrides {
    /// Optional replacement chain network profile.
    pub network_profile: Option<ChainNetworkProfileIdentifier>,
    /// Optional replacement registry contract principal.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement entitlement contract principal.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement `B_freeze` snapshot root.
    pub b_freeze_snapshot_root: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds a valid [`ValidatedNetworkContractBindingConstructorParams`] coherent with `network_profile`.
#[must_use]
pub fn build_validated_network_contract_binding_constructor_params(
    overrides: ValidatedNetworkContractBindingConstructorParamsOverrides,
) -> ValidatedNetworkContractBindingConstructorParams {
    let network_profile = overrides
        .network_profile
        .unwrap_or(ChainNetworkProfileIdentifier::BaseMainnet);
    let form = network_profile.principal_form();
    let registry_contract = overrides
        .registry_contract
        .unwrap_or_else(|| build_contract_principal_for_form(form, 0x21));
    let entitlement_contract = overrides
        .entitlement_contract
        .unwrap_or_else(|| build_contract_principal_for_form(form, 0x22));
    let b_freeze_snapshot_root = overrides
        .b_freeze_snapshot_root
        .unwrap_or(match network_profile.chain_identifier() {
            ChainIdentifier::Base => None,
            ChainIdentifier::ChainPq => Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
        });
    ValidatedNetworkContractBindingConstructorParams {
        network_profile,
        registry_contract,
        entitlement_contract,
        b_freeze_snapshot_root,
    }
}

/// Builds a validated [`ValidatedNetworkContractBinding`] via [`ValidatedNetworkContractBinding::try_new`].
#[must_use]
pub fn build_validated_network_contract_binding(
    overrides: ValidatedNetworkContractBindingConstructorParamsOverrides,
) -> ValidatedNetworkContractBinding {
    ValidatedNetworkContractBinding::try_new(
        build_validated_network_contract_binding_constructor_params(overrides),
    )
    .expect("built ValidatedNetworkContractBindingConstructorParams satisfy profile contract invariants")
}

/// Optional field overrides for [`build_validated_network_contract_bindings_constructor_params`] and [`build_validated_network_contract_bindings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedNetworkContractBindingsConstructorParamsOverrides {
    /// Optional replacement profile-to-binding map.
    pub bindings: Option<BTreeMap<ChainNetworkProfileIdentifier, ValidatedNetworkContractBinding>>,
}

/// Builds a valid [`ValidatedNetworkContractBindingsConstructorParams`] covering `BaseMainnet`.
#[must_use]
pub fn build_validated_network_contract_bindings_constructor_params(
    overrides: ValidatedNetworkContractBindingsConstructorParamsOverrides,
) -> ValidatedNetworkContractBindingsConstructorParams {
    let bindings = overrides.bindings.unwrap_or_else(|| {
        let binding = build_validated_network_contract_binding(
            ValidatedNetworkContractBindingConstructorParamsOverrides::default(),
        );
        let mut map = BTreeMap::new();
        map.insert(binding.network_profile(), binding);
        map
    });
    ValidatedNetworkContractBindingsConstructorParams { bindings }
}

/// Optional field overrides for [`build_single_network_contract_binding_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SingleNetworkContractBindingParamsOverrides {
    /// Optional replacement single network contract binding.
    pub binding: Option<ValidatedNetworkContractBinding>,
}

/// Builds a valid [`SingleNetworkContractBindingParams`].
#[must_use]
pub fn build_single_network_contract_binding_params(
    overrides: SingleNetworkContractBindingParamsOverrides,
) -> SingleNetworkContractBindingParams {
    SingleNetworkContractBindingParams {
        binding: overrides.binding.unwrap_or_else(|| {
            build_validated_network_contract_binding(
                ValidatedNetworkContractBindingConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`ValidatedNetworkContractBindings`] via [`ValidatedNetworkContractBindings::try_new`].
#[must_use]
pub fn build_validated_network_contract_bindings(
    overrides: ValidatedNetworkContractBindingsConstructorParamsOverrides,
) -> ValidatedNetworkContractBindings {
    ValidatedNetworkContractBindings::try_new(
        build_validated_network_contract_bindings_constructor_params(overrides),
    )
    .expect("built ValidatedNetworkContractBindingsConstructorParams satisfy non-empty profile bindings")
}

/// Optional field overrides for [`build_validated_device_pairing_policy_constructor_params`] and [`build_validated_device_pairing_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedDevicePairingPolicyConstructorParamsOverrides {
    /// Optional replacement pairing stage member.
    pub pairing_stage: Option<PairingStageIdentifier>,
    /// Optional replacement pairwise KEM cipher suite.
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement commit-reveal form descriptor.
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement SAS confirmation form descriptor.
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
}

/// Builds a valid [`ValidatedDevicePairingPolicyConstructorParams`].
#[must_use]
pub fn build_validated_device_pairing_policy_constructor_params(
    overrides: ValidatedDevicePairingPolicyConstructorParamsOverrides,
) -> ValidatedDevicePairingPolicyConstructorParams {
    ValidatedDevicePairingPolicyConstructorParams {
        pairing_stage: overrides
            .pairing_stage
            .unwrap_or(PairingStageIdentifier::Q17g),
        kem_suite: overrides
            .kem_suite
            .unwrap_or(PairingKemSuite::PureMlKem1024),
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
    }
}

/// Optional field overrides for [`build_validated_device_pairing_policy_spec_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedDevicePairingPolicySpecParamsOverrides {
    /// Optional replacement pairing stage member.
    pub pairing_stage: Option<PairingStageIdentifier>,
    /// Optional replacement pairwise KEM cipher suite.
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement anti-grinding pair.
    pub anti_grinding_pair: Option<ValidatedPairingAntiGrindingPair>,
}

/// Builds a valid [`ValidatedDevicePairingPolicySpecParams`].
#[must_use]
pub fn build_validated_device_pairing_policy_spec_params(
    overrides: ValidatedDevicePairingPolicySpecParamsOverrides,
) -> ValidatedDevicePairingPolicySpecParams {
    ValidatedDevicePairingPolicySpecParams {
        pairing_stage: overrides
            .pairing_stage
            .unwrap_or(PairingStageIdentifier::Q17g),
        kem_suite: overrides
            .kem_suite
            .unwrap_or(PairingKemSuite::PureMlKem1024),
        anti_grinding_pair: overrides
            .anti_grinding_pair
            .unwrap_or(ValidatedPairingAntiGrindingPair::CommitThenRevealWithInteractiveSas),
    }
}

/// Builds a validated [`ValidatedDevicePairingPolicy`] via [`ValidatedDevicePairingPolicy::try_new`].
#[must_use]
pub fn build_validated_device_pairing_policy(
    overrides: ValidatedDevicePairingPolicyConstructorParamsOverrides,
) -> ValidatedDevicePairingPolicy {
    ValidatedDevicePairingPolicy::try_new(build_validated_device_pairing_policy_constructor_params(
        overrides,
    ))
    .expect("built ValidatedDevicePairingPolicyConstructorParams satisfy Q17g anti-grinding rules")
}

/// Optional field overrides for [`build_validated_priced_payment_binding_constructor_params`] and [`build_validated_priced_payment_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedPricedPaymentBindingConstructorParamsOverrides {
    /// Optional replacement payment member.
    pub payment_member: Option<PaymentIdentifier>,
    /// Optional replacement payment asset product.
    pub payment_asset_id: Option<PaymentAssetId>,
    /// Optional replacement positive minor-unit price.
    pub price: Option<CheckedPaymentAmount>,
    /// Optional replacement funding mode.
    pub funding_mode: Option<PaymentFundingMode>,
}

/// Builds a valid [`ValidatedPricedPaymentBindingConstructorParams`] coherent with `payment_member`.
#[must_use]
pub fn build_validated_priced_payment_binding_constructor_params(
    overrides: ValidatedPricedPaymentBindingConstructorParamsOverrides,
) -> ValidatedPricedPaymentBindingConstructorParams {
    let payment_member = overrides
        .payment_member
        .unwrap_or(PaymentIdentifier::Native);
    let payment_asset_id = overrides.payment_asset_id.unwrap_or_else(|| {
        let expected_form = payment_member.expected_payment_asset_form();
        let view = match expected_form {
            PaymentAssetIdFormDescriptor::Caip19Native => {
                PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
                    asset_kind: PaymentAssetKindIdentifier::Native,
                    asset_id: [0x51_u8; BYTES64_IDENTIFIER_BYTES],
                    caip19_asset_type: "eip155:8453/slip44:60".to_owned(),
                })
            }
            PaymentAssetIdFormDescriptor::Caip19ContractAsset => {
                PaymentAssetIdView::Caip19ContractAsset(Caip19PaymentAssetView {
                    asset_kind: PaymentAssetKindIdentifier::ContractAsset,
                    asset_id: [0x52_u8; BYTES64_IDENTIFIER_BYTES],
                    caip19_asset_type:
                        "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".to_owned(),
                })
            }
            PaymentAssetIdFormDescriptor::Digest => {
                PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
                    asset_kind: PaymentAssetKindIdentifier::Native,
                    asset_id: [0x51_u8; BYTES64_IDENTIFIER_BYTES],
                    caip19_asset_type: "eip155:8453/slip44:60".to_owned(),
                })
            }
        };
        build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(expected_form),
            view: Some(view),
        })
    });
    let price = overrides.price.unwrap_or_else(|| {
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(1_000_000),
        })
    });
    let funding_mode = overrides
        .funding_mode
        .unwrap_or(PaymentFundingMode::BuyerSelfFunded);
    ValidatedPricedPaymentBindingConstructorParams {
        payment_member,
        payment_asset_id,
        price,
        funding_mode,
    }
}

/// Builds a validated [`ValidatedPricedPaymentBinding`] via [`ValidatedPricedPaymentBinding::try_new`].
#[must_use]
pub fn build_validated_priced_payment_binding(
    overrides: ValidatedPricedPaymentBindingConstructorParamsOverrides,
) -> ValidatedPricedPaymentBinding {
    ValidatedPricedPaymentBinding::try_new(
        build_validated_priced_payment_binding_constructor_params(overrides),
    )
    .expect(
        "built ValidatedPricedPaymentBindingConstructorParams satisfy buyer-funded payment rules",
    )
}

/// Optional field overrides for [`build_validated_publisher_issuance_policy_constructor_params`] and [`build_validated_publisher_issuance_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
    /// Optional replacement target chain.
    pub target_chain: Option<ChainIdentifier>,
    /// Optional replacement available-for-sale flag.
    pub available_for_sale: Option<bool>,
    /// Optional replacement catalog plaintext disclosure mode.
    pub disclosure: Option<PublisherCatalogDisclosureKind>,
    /// Optional replacement `Base` pricing policy.
    pub base_pricing_policy: Option<Option<BaseCatalogPricingPolicy>>,
    /// Optional replacement priced payment binding.
    pub payment: Option<Option<ValidatedPricedPaymentBinding>>,
    /// Optional replacement per-request approval flag.
    pub require_per_request_approval: Option<bool>,
}

/// Builds a valid [`ValidatedPublisherIssuancePolicyConstructorParams`] defaulting to `$0.00` public-plaintext on `Base`.
#[must_use]
pub fn build_validated_publisher_issuance_policy_constructor_params(
    overrides: ValidatedPublisherIssuancePolicyConstructorParamsOverrides,
) -> ValidatedPublisherIssuancePolicyConstructorParams {
    let target_chain = overrides.target_chain.unwrap_or(ChainIdentifier::Base);
    let available_for_sale = overrides.available_for_sale.unwrap_or(true);
    let disclosure = overrides
        .disclosure
        .unwrap_or(PublisherCatalogDisclosureKind::PublicPlaintext);
    let payment = overrides.payment.unwrap_or(None);
    let base_pricing_policy = overrides.base_pricing_policy.unwrap_or(
        match (target_chain, available_for_sale, payment.is_some()) {
            (ChainIdentifier::Base, true, false) => {
                Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)
            }
            (ChainIdentifier::Base, true, true) => {
                Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof)
            }
            (ChainIdentifier::Base, false, _) | (ChainIdentifier::ChainPq, _, _) => None,
        },
    );
    ValidatedPublisherIssuancePolicyConstructorParams {
        target_chain,
        available_for_sale,
        disclosure,
        base_pricing_policy,
        payment,
        require_per_request_approval: overrides.require_per_request_approval.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_validated_publisher_issuance_spec_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedPublisherIssuanceSpecParamsOverrides {
    /// Optional replacement closed publisher issuance specification.
    pub spec: Option<ValidatedPublisherIssuanceSpec>,
}

/// Builds a valid [`ValidatedPublisherIssuanceSpecParams`].
#[must_use]
pub fn build_validated_publisher_issuance_spec_params(
    overrides: ValidatedPublisherIssuanceSpecParamsOverrides,
) -> ValidatedPublisherIssuanceSpecParams {
    ValidatedPublisherIssuanceSpecParams {
        spec: overrides
            .spec
            .unwrap_or(ValidatedPublisherIssuanceSpec::NotAvailableForSale),
    }
}

/// Builds a validated [`ValidatedPublisherIssuancePolicy`] via [`ValidatedPublisherIssuancePolicy::try_new`].
#[must_use]
pub fn build_validated_publisher_issuance_policy(
    overrides: ValidatedPublisherIssuancePolicyConstructorParamsOverrides,
) -> ValidatedPublisherIssuancePolicy {
    ValidatedPublisherIssuancePolicy::try_new(
        build_validated_publisher_issuance_policy_constructor_params(overrides),
    )
    .expect("built ValidatedPublisherIssuancePolicyConstructorParams satisfy LC-03 issuance rules")
}
