//! Unit tests for `ChainInputSlot` single-use predicates, narrowed closed-set subset projections, [`ValidatedBasePricingPolicySet`], [`ValidatedStageSettlementTierPolicy`], [`ResourceEstimationInputForm`], and [`ChainDeclaredEffect`] projections.

use std::collections::BTreeSet;

use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor,
};
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::ledger_views::BaseCatalogPricingPolicy;

use super::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, ChainDeclaredEffect,
    ChainEffectPosture, ChainFinalityMode, ChainInputSlot, ChainOperation,
    ChainPqAdmittedVerifierForm, ChainPqPricedHashCardForm, ChainPqRecipientArchiveEnvelopeForm,
    NonArchiveChainOperation, PricedSettlementTier, PureLatticePqVerifierForm,
    ResourceEstimationInputForm, ValidatedBasePricingPolicySet, ValidatedStageSettlementTierPolicy,
};

/// Covers: LC-07, LC-10, X33, BRANCH-INPUT-SLOT-BORROWED-INSPECTION-AND-NON-CONSUMING
/// Contract: ChainInputSlot::accepts_borrowed_single_use_inspection returns true solely for ResourceEstimationTarget (false on the remaining 12 slots), and consumes_single_use_input returns false across all 13 slots.
/// Arrange: ChainInputSlot::ALL across all 13 slots.
/// Act: evaluate accepts_borrowed_single_use_inspection() and consumes_single_use_input() on every slot.
/// Assert: ResourceEstimationTarget projects (true, false) and each of the other 12 slots projects (false, false).
#[test]
fn input_slots_flag_borrow_only_inspection_solely_on_estimation_and_never_consume_single_use() {
    // Arrange
    let slots = ChainInputSlot::ALL;

    // Act
    let flags: Vec<(ChainInputSlot, bool, bool)> = slots
        .into_iter()
        .map(|s| {
            (
                s,
                s.accepts_borrowed_single_use_inspection(),
                s.consumes_single_use_input(),
            )
        })
        .collect();

    // Assert
    for (slot, borrows, consumes) in flags {
        assert!(!consumes);
        if slot == ChainInputSlot::ResourceEstimationTarget {
            assert!(borrows);
        } else {
            assert!(!borrows);
        }
    }
} // input_slots_flag_borrow_only_inspection_solely_on_estimation_and_never_consume_single_use

/// Covers: LC-03, LC-04, LC-05, LC-07, LC-10, BS29, S23, S43, X33, BRANCH-PRICED-TIER-SUBSET-AND-ESTIMATION-FORM-PROJECTIONS
/// Contract: PricedSettlementTier, all 7 narrowed closed-set subsets, ValidatedBasePricingPolicySet, ValidatedStageSettlementTierPolicy, and ResourceEstimationInputForm project exact canonical spellings, widened identifiers, policy sets, tier floors, ChainFormsIdentifier, and single-use borrow flags.
/// Arrange: ALL slices of PricedSettlementTier, all 7 narrowed subsets, and ValidatedBasePricingPolicySet, plus Unpriced/PricedSoftOrHigher tier policies and all 4 ResourceEstimationInputForm arms across Evm and Pq.
/// Act: evaluate name(), into_*(), is_priced(), minimum_settlement_tier(), chain_forms_identifier(), and borrows_single_use_product().
/// Assert: every subset projects distinct snake-case spellings and exact widened targets excluding RecoverArchiveEnvelope, Included, classical Schnorr on Chain_PQ, and Q17g pairwise archive envelopes; pricing sets contain PublicPlaintextZeroPrice; and borrows_single_use_product is true solely on BorrowedSignedIntent and BorrowedClaimVoucher.
#[test]
fn priced_tier_narrowed_subsets_policy_sets_and_estimation_forms_project_exact_targets() {
    // Arrange
    let unpriced_policy = ValidatedStageSettlementTierPolicy::Unpriced {
        minimum_tier: SettlementTierIdentifier::Included,
    };
    let priced_policy =
        ValidatedStageSettlementTierPolicy::PricedSoftOrHigher(PricedSettlementTier::Hard);
    let estimation_cases = [
        (
            ResourceEstimationInputForm::UnsignedIntentTranscript(
                ChainIntentTranscriptFormDescriptor::EvmEip712,
            ),
            ChainFormsIdentifier::Evm,
            false,
        ),
        (
            ResourceEstimationInputForm::UnsignedIntentTranscript(
                ChainIntentTranscriptFormDescriptor::PqMlDsa87,
            ),
            ChainFormsIdentifier::Pq,
            false,
        ),
        (
            ResourceEstimationInputForm::StatementTranscript(
                ChainStatementTranscriptFormDescriptor::Delivery(
                    ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
                ),
            ),
            ChainFormsIdentifier::Evm,
            false,
        ),
        (
            ResourceEstimationInputForm::StatementTranscript(
                ChainStatementTranscriptFormDescriptor::RecipientPop(
                    ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey,
                ),
            ),
            ChainFormsIdentifier::Pq,
            false,
        ),
        (
            ResourceEstimationInputForm::BorrowedSignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            ),
            ChainFormsIdentifier::Evm,
            true,
        ),
        (
            ResourceEstimationInputForm::BorrowedSignedIntent(
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ),
            ChainFormsIdentifier::Pq,
            true,
        ),
        (
            ResourceEstimationInputForm::BorrowedClaimVoucher(
                ClaimVoucherFormDescriptor::BaseDualSigned,
            ),
            ChainFormsIdentifier::Evm,
            true,
        ),
        (
            ResourceEstimationInputForm::BorrowedClaimVoucher(
                ClaimVoucherFormDescriptor::PqPureMlDsa87,
            ),
            ChainFormsIdentifier::Pq,
            true,
        ),
    ];

    // Act
    let widened_tiers = PricedSettlementTier::ALL.map(PricedSettlementTier::into_settlement_tier);
    let widened_non_archive =
        NonArchiveChainOperation::ALL.map(NonArchiveChainOperation::into_chain_operation);

    // Assert
    assert_eq!(
        widened_tiers,
        [
            SettlementTierIdentifier::Soft,
            SettlementTierIdentifier::Hard,
            SettlementTierIdentifier::Settled,
        ]
    );
    assert_eq!(
        NonArchiveChainOperation::ALL.map(|op| (op.name(), op.into_chain_operation())),
        [
            (
                "read_service_declaration",
                ChainOperation::ReadServiceDeclaration
            ),
            (
                "current_settlement_reference",
                ChainOperation::CurrentSettlementReference
            ),
            (
                "inspect_reference_tier",
                ChainOperation::InspectReferenceTier
            ),
            (
                "evaluate_authorization",
                ChainOperation::EvaluateAuthorization
            ),
            (
                "evaluate_authorization_batch",
                ChainOperation::EvaluateAuthorizationBatch
            ),
            (
                "read_deployment_and_locators",
                ChainOperation::ReadDeploymentAndLocators
            ),
            (
                "read_asset_supply_and_parameter_sets",
                ChainOperation::ReadAssetSupplyAndParameterSets
            ),
            (
                "read_entitlement_transitions_and_locks",
                ChainOperation::ReadEntitlementTransitionsAndLocks
            ),
            (
                "read_grant_requests_batch",
                ChainOperation::ReadGrantRequestsBatch
            ),
            (
                "read_account_and_envelope_keys",
                ChainOperation::ReadAccountAndEnvelopeKeys
            ),
            (
                "verify_state_and_event_proofs",
                ChainOperation::VerifyStateAndEventProofs
            ),
            (
                "estimate_fee_and_resources",
                ChainOperation::EstimateFeeAndResources
            ),
        ]
    );
    assert!(!widened_non_archive.contains(&ChainOperation::RecoverArchiveEnvelope));
    assert_eq!(
        BaseUnpricedHashCardForm::ALL.map(|f| (f.name(), f.into_hash_card_form())),
        [
            (
                "first_finder_escrow_public",
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
            ),
            (
                "public_rights_holder",
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
            ),
            (
                "project_package_dogfood",
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
            ),
        ]
    );
    assert_eq!(
        ChainPqPricedHashCardForm::ALL.map(|f| (f.name(), f.into_hash_card_form())),
        [
            (
                "public_rights_holder",
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
            ),
            (
                "project_package_dogfood",
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
            ),
            (
                "confidential_catalog",
                DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential
            ),
        ]
    );
    assert_eq!(
        PureLatticePqVerifierForm::ALL.map(|f| (f.name(), f.into_verifier_form())),
        [
            ("cat5_regime_b", VerifierForm::Lnp22VeCat5RegimeB),
            ("cat5_regime_a", VerifierForm::Lnp22VeCat5RegimeA),
            ("cat3_regime_b", VerifierForm::Lnp22VeCat3RegimeB),
            ("cat3_regime_a", VerifierForm::Lnp22VeCat3RegimeA),
        ]
    );
    assert_eq!(
        ChainPqAdmittedVerifierForm::ALL.map(|f| (f.name(), f.into_verifier_form())),
        [
            ("lnp22_ve_cat5_regime_b", VerifierForm::Lnp22VeCat5RegimeB),
            ("lnp22_ve_cat5_regime_a", VerifierForm::Lnp22VeCat5RegimeA),
            (
                "alternative_d_conjunctive_regime_b",
                VerifierForm::AlternativeDConjunctiveRegimeB
            ),
            (
                "alternative_d_conjunctive_regime_a",
                VerifierForm::AlternativeDConjunctiveRegimeA
            ),
            ("lnp22_ve_cat3_regime_b", VerifierForm::Lnp22VeCat3RegimeB),
            ("lnp22_ve_cat3_regime_a", VerifierForm::Lnp22VeCat3RegimeA),
        ]
    );
    assert_eq!(
        BaseRecipientArchiveEnvelopeForm::ALL.map(|f| (f.name(), f.into_envelope_form())),
        [
            (
                "c12_mp_cat5_asset_mlwe",
                EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            ),
            (
                "boneh_boyen_bls12_381_asset_elgamal",
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            ),
            (
                "boneh_boyen_bls12_381_entitlement_elgamal",
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ),
            (
                "boneh_boyen_bn254_asset_elgamal",
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
            ),
            (
                "boneh_boyen_bn254_entitlement_elgamal",
                EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            ),
            (
                "alternative_d_dual_entitlement",
                EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
            ),
            (
                "c12_mp_cat3_asset_mlwe",
                EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            ),
        ]
    );
    for env in BaseRecipientArchiveEnvelopeForm::ALL {
        assert!(
            env.into_envelope_form()
                .envelope_algebra()
                .is_recipient_delivery_algebra()
        );
    }
    assert_eq!(
        ChainPqRecipientArchiveEnvelopeForm::ALL.map(|f| (f.name(), f.into_envelope_form())),
        [
            (
                "cat5_asset_mlwe",
                EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
            ),
            (
                "conjunctive_alternative_d_entitlement",
                EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
            ),
            (
                "cat3_asset_mlwe",
                EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe
            ),
        ]
    );
    assert_eq!(
        ValidatedBasePricingPolicySet::ZeroPricePublicOnly.name(),
        "zero_price_public_only"
    );
    assert_eq!(
        ValidatedBasePricingPolicySet::ZeroPricePublicOnly.into_pricing_policy_set(),
        BTreeSet::from([BaseCatalogPricingPolicy::PublicPlaintextZeroPrice])
    );
    assert_eq!(
        ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof.name(),
        "with_project_dogfood_flow_proof"
    );
    assert_eq!(
        ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof.into_pricing_policy_set(),
        BTreeSet::from([
            BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
            BaseCatalogPricingPolicy::ProjectDogfoodFlowProof,
        ])
    );
    assert!(!unpriced_policy.is_priced());
    assert_eq!(
        unpriced_policy.minimum_settlement_tier(),
        SettlementTierIdentifier::Included
    );
    assert!(priced_policy.is_priced());
    assert_eq!(
        priced_policy.minimum_settlement_tier(),
        SettlementTierIdentifier::Hard
    );
    for (form, expected_forms, expected_borrows) in estimation_cases {
        assert_eq!(form.chain_forms_identifier(), expected_forms);
        assert_eq!(form.borrows_single_use_product(), expected_borrows);
    }
} // priced_tier_narrowed_subsets_policy_sets_and_estimation_forms_project_exact_targets

/// Covers: LC-04, BRANCH-DECLARED-EFFECT-READ-ONLY, BRANCH-DECLARED-EFFECT-IRREVERSIBLE
/// Contract: ChainDeclaredEffect::ReadOnlyExternalView projects (ReadOnlyExternalView, false, None, false) and IrreversibleMutation projects (IrreversibleMutation, true, Some(finality_mode), refusal_can_follow_own_effect).
/// Arrange: ChainDeclaredEffect::ReadOnlyExternalView and ChainDeclaredEffect::IrreversibleMutation { finality_mode: Resumable, refusal_can_follow_own_effect: true }.
/// Act: evaluate effect_posture(), performs_irreversible_effect(), finality_mode(), and refusal_can_follow_own_effect() on both arms.
/// Assert: ReadOnlyExternalView returns (ReadOnlyExternalView, false, None, false) and IrreversibleMutation returns (IrreversibleMutation, true, Some(Resumable), true).
#[test]
fn declared_effect_projects_read_only_and_irreversible_posture_flags() {
    // Arrange
    let read_only = ChainDeclaredEffect::ReadOnlyExternalView;
    let irreversible = ChainDeclaredEffect::IrreversibleMutation {
        finality_mode: ChainFinalityMode::Resumable,
        refusal_can_follow_own_effect: true,
    };

    // Act
    let ro_tuple = (
        read_only.effect_posture(),
        read_only.performs_irreversible_effect(),
        read_only.finality_mode(),
        read_only.refusal_can_follow_own_effect(),
    );
    let irr_tuple = (
        irreversible.effect_posture(),
        irreversible.performs_irreversible_effect(),
        irreversible.finality_mode(),
        irreversible.refusal_can_follow_own_effect(),
    );

    // Assert
    assert_eq!(
        ro_tuple,
        (ChainEffectPosture::ReadOnlyExternalView, false, None, false)
    );
    assert_eq!(
        irr_tuple,
        (
            ChainEffectPosture::IrreversibleMutation,
            true,
            Some(ChainFinalityMode::Resumable),
            true
        )
    );
} // declared_effect_projects_read_only_and_irreversible_posture_flags
