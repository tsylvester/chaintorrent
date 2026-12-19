//! Unit tests for `ChainIdentifier` width/form/pricing/capability projections and closed policy identifier projections (`LC-03`–`LC-07`, `LC-10`, `LC-11`, `LC04`, `BS29`, `BS36`, `S23`, `S43`).

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use super::{
    ArchiveEnvelopeSourceKind, AuthorizationDecision, BaseCatalogPricingPolicy, ChainIdentifier,
    EntitlementTransitionKind, SponsorshipQuotaStatus,
};

/// Covers: LC-03, LC-04, LC-05, LC-06, LC-07, LC-10, LC-11, LC04, BS29, BS36, S23, S43, BRANCH-CHAIN-PROJECTIONS-BASE, BRANCH-CHAIN-PROJECTIONS-CHAIN-PQ, BRANCH-BASE-CATALOG-PRICING-POLICY-ADMITTED, BRANCH-BASE-CATALOG-PRICING-POLICY-REFUSED, BRANCH-CHAIN-PQ-REFUSES-STANDALONE-CLASSICAL-CAPABILITY, BRANCH-POLICY-IDENTIFIER-PROJECTIONS
/// Contract: ChainIdentifier projects exact Base (20/32/32 B, Evm) vs Chain_PQ (64/64/64 B, Pq) forms and proof flags, enforces Base $0.00 public-plaintext and public dogfood pricing vs Chain_PQ confidential/free/paid catalogs, refuses standalone Bls12_381 and Bn254 on Chain_PQ, and policy identifiers project decryption, DeliveryPurpose bijection, sponsorship admission, and archive chain ownership.
/// Arrange: ChainIdentifier::{Base, ChainPq}, BaseCatalogPricingPolicy::ALL, PlaintextRootDisclosureMode::ALL, AlgebraicCapabilityChoice::ALL, AuthorizationDecision::ALL, EntitlementTransitionKind::ALL, SponsorshipQuotaStatus::ALL, and ArchiveEnvelopeSourceKind::ALL.
/// Act: evaluate all width/form projections, pricing predicates, capability predicates, and policy identifier projections.
/// Assert: every projection and predicate matches its exact Base or Chain_PQ domain contract.
#[test]
fn chain_and_policy_identifiers_project_widths_pricing_capabilities_and_delivery_bijection() {
    // Arrange
    let base = ChainIdentifier::Base;
    let pq = ChainIdentifier::ChainPq;

    // Act
    let base_tuple = (
        base.chain_forms_identifier(),
        base.word_layout(),
        base.suite_chain_forms(),
        base.principal_byte_width(),
        base.principal_form(),
        base.entitlement_byte_width(),
        base.entitlement_form(),
        base.block_and_tx_hash_byte_width(),
        base.caip2_namespace(),
        base.signed_intent_form(),
        base.claim_voucher_form(),
        base.requires_ct_jmt_and_receipt_proofs(),
    );
    let pq_tuple = (
        pq.chain_forms_identifier(),
        pq.word_layout(),
        pq.suite_chain_forms(),
        pq.principal_byte_width(),
        pq.principal_form(),
        pq.entitlement_byte_width(),
        pq.entitlement_form(),
        pq.block_and_tx_hash_byte_width(),
        pq.caip2_namespace(),
        pq.signed_intent_form(),
        pq.claim_voucher_form(),
        pq.requires_ct_jmt_and_receipt_proofs(),
    );

    // Assert
    assert_eq!(
        base_tuple,
        (
            ChainFormsIdentifier::Evm,
            ChainWordLayout::EvmWords256,
            SuiteChainFormsIdentifier::Evm,
            20,
            PrincipalIdFormDescriptor::EvmBytes20,
            32,
            EntitlementIdFormDescriptor::EvmUint256,
            32,
            Caip2ChainNamespace::Eip155,
            SignedIntentFormDescriptor::EvmEip712,
            ClaimVoucherFormDescriptor::BaseDualSigned,
            false,
        )
    );
    assert_eq!(
        pq_tuple,
        (
            ChainFormsIdentifier::Pq,
            ChainWordLayout::PqWords512,
            SuiteChainFormsIdentifier::ChainPq,
            64,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            64,
            Caip2ChainNamespace::ChainPq,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            true,
        )
    );

    assert!(base.admits_base_catalog_pricing(
        Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice),
        false,
        PlaintextRootDisclosureMode::Public,
    ));
    assert!(!base.admits_base_catalog_pricing(
        Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice),
        true,
        PlaintextRootDisclosureMode::Public,
    ));
    assert!(base.admits_base_catalog_pricing(
        Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof),
        true,
        PlaintextRootDisclosureMode::Public,
    ));
    assert!(base.admits_base_catalog_pricing(
        Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof),
        false,
        PlaintextRootDisclosureMode::Public,
    ));
    assert!(!base.admits_base_catalog_pricing(None, false, PlaintextRootDisclosureMode::Public));
    for confidential in [
        PlaintextRootDisclosureMode::Keyed,
        PlaintextRootDisclosureMode::Absent,
    ] {
        for policy in BaseCatalogPricingPolicy::ALL {
            assert!(!base.admits_base_catalog_pricing(Some(policy), false, confidential));
            assert!(!base.admits_base_catalog_pricing(Some(policy), true, confidential));
        }
        assert!(pq.admits_base_catalog_pricing(None, false, confidential));
        assert!(pq.admits_base_catalog_pricing(None, true, confidential));
    }
    assert!(pq.admits_base_catalog_pricing(None, true, PlaintextRootDisclosureMode::Public));
    assert!(!pq.admits_base_catalog_pricing(
        Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice),
        false,
        PlaintextRootDisclosureMode::Public,
    ));

    for choice in AlgebraicCapabilityChoice::ALL {
        assert!(base.admits_capability_choice(choice));
    }
    assert!(!pq.admits_capability_choice(AlgebraicCapabilityChoice::Bls12_381));
    assert!(!pq.admits_capability_choice(AlgebraicCapabilityChoice::Bn254));
    assert!(pq.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5));
    assert!(pq.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat3));
    assert!(pq.admits_capability_choice(AlgebraicCapabilityChoice::DualModuleLweBls12_381));

    assert!(AuthorizationDecision::Authorized.authorizes_decryption_attempt());
    assert!(!AuthorizationDecision::PendingSettlement.authorizes_decryption_attempt());
    assert!(!AuthorizationDecision::Denied.authorizes_decryption_attempt());

    assert_eq!(
        EntitlementTransitionKind::ALL.map(EntitlementTransitionKind::delivery_purpose),
        [
            DeliveryPurpose::Mint,
            DeliveryPurpose::Grant,
            DeliveryPurpose::Resale,
            DeliveryPurpose::Replacement,
        ]
    );
    for kind in EntitlementTransitionKind::ALL {
        assert_eq!(
            EntitlementTransitionKind::from_delivery_purpose(kind.delivery_purpose()),
            kind
        );
    }

    assert!(SponsorshipQuotaStatus::AdmittedWithinCap.is_admitted());
    assert!(!SponsorshipQuotaStatus::GlobalWindowExhausted.is_admitted());
    assert!(!SponsorshipQuotaStatus::LiabilityCeilingReached.is_admitted());
    assert!(!SponsorshipQuotaStatus::IdentityWindowExhausted.is_admitted());

    assert_eq!(
        ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog.chain_identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(
        ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree.chain_identifier(),
        ChainIdentifier::ChainPq
    );
} // chain_and_policy_identifiers_project_widths_pricing_capabilities_and_delivery_bijection
