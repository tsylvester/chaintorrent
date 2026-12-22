//! Unit tests proving `PublishStagePreEffectRefusalDetail` and `PublishStageSettledRefusalDetail` kind projection, `Display` parity, and verbatim widening into `PublishStageRefusalDetail` for [`super`].

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier, UpstreamAttestationPresence,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    CatalogPricingTier, KeyDerivationLineage, PublishStageIdentifier, PublishStageInputSlotRole,
    PublishStageOperationKind,
};

use super::interface::{
    ClaimVoucherRejectionReason, ContentTermsRejectionReason, KeyHierarchyRejectionReason,
    PublishStagePreEffectRefusalDetail, PublishStageRefusalDetail,
    PublishStageSettledRefusalDetail,
};

/// Covers: PC-01, PC-02, PC-03, CR-05, LC-03, LI-01, XA-04, BRANCH-NARROWED-REFUSAL-DETAIL-PROJECTIONS
/// Contract: every `PublishStagePreEffectRefusalDetail` (14 variants) and `PublishStageSettledRefusalDetail` (2 variants) projects its exact `PublishStageRefusalDetailKind` and widens verbatim into `PublishStageRefusalDetail`.
/// Arrange: all 14 `PublishStagePreEffectRefusalDetail` variants and both `PublishStageSettledRefusalDetail` variants paired with their expected widened `PublishStageRefusalDetail` values.
/// Act: evaluate `kind()`, `Display`, and `into_refusal_detail()` on each narrowed refusal detail.
/// Assert: each narrowed detail's `kind()` and `Display` match its widened `PublishStageRefusalDetail`, and `into_refusal_detail()` equals the expected widened variant verbatim.
#[test]
fn narrowed_refusal_details_project_kind_and_widen_verbatim() {
    // Arrange
    let outcome = build_observed_settlement_outcome(Default::default());
    let pre_cases = [
        (
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::PieceGeometry,
            },
            PublishStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::PieceGeometry,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: PublishStageIdentifier::ExplicitPublisher,
            },
            PublishStageRefusalDetail::UnselectedIdentifier {
                identifier: PublishStageIdentifier::ExplicitPublisher,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::LiveLeaseConflict,
            PublishStageRefusalDetail::LiveLeaseConflict,
        ),
        (
            PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
            PublishStageRefusalDetail::KeyPayloadMismatch,
        ),
        (
            PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected { proof_class: None },
            PublishStageRefusalDetail::PublisherAuthorityRejected { proof_class: None },
        ),
        (
            PublishStagePreEffectRefusalDetail::MissingDayOnePqKeyCommitment {
                chain_namespace: Caip2ChainNamespace::Eip155,
            },
            PublishStageRefusalDetail::MissingDayOnePqKeyCommitment {
                chain_namespace: Caip2ChainNamespace::Eip155,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::DeploymentMetadataRegistrationRefused {
                slot: PublishStageInputSlotRole::MerkleCommitments,
            },
            PublishStageRefusalDetail::DeploymentMetadataRegistrationRefused {
                slot: PublishStageInputSlotRole::MerkleCommitments,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::EscrowPublisherRightsForbidden {
                operation: PublishStageOperationKind::PublishDeployment,
                pricing_tier: CatalogPricingTier::ExplicitPricedProjectDogfood,
            },
            PublishStageRefusalDetail::EscrowPublisherRightsForbidden {
                operation: PublishStageOperationKind::PublishDeployment,
                pricing_tier: CatalogPricingTier::ExplicitPricedProjectDogfood,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::EscrowMaintainerCommitmentForbidden,
            PublishStageRefusalDetail::EscrowMaintainerCommitmentForbidden,
        ),
        (
            PublishStagePreEffectRefusalDetail::UpstreamAttestationRefused {
                presence: UpstreamAttestationPresence::SignedSourceStatement,
            },
            PublishStageRefusalDetail::UpstreamAttestationRefused {
                presence: UpstreamAttestationPresence::SignedSourceStatement,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::ClaimVoucherRejected {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                proof_class: ClaimProofClassIdentifier::Provenance,
                reason: ClaimVoucherRejectionReason::ExpiredOrNotYetValid,
            },
            PublishStageRefusalDetail::ClaimVoucherRejected {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                proof_class: ClaimProofClassIdentifier::Provenance,
                reason: ClaimVoucherRejectionReason::ExpiredOrNotYetValid,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                lineage: KeyDerivationLineage::FirstFinderRandom,
                kdf_suite: SuiteKdfIdentifier::Kmac256,
                reason: KeyHierarchyRejectionReason::UnexpectedDerivationSeed,
            },
            PublishStageRefusalDetail::KeyDerivationPolicyRefused {
                lineage: KeyDerivationLineage::FirstFinderRandom,
                kdf_suite: SuiteKdfIdentifier::Kmac256,
                reason: KeyHierarchyRejectionReason::UnexpectedDerivationSeed,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::Eip155,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            PublishStageRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::Eip155,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
        (
            PublishStagePreEffectRefusalDetail::ContentTermsRejected {
                pricing_tier: CatalogPricingTier::ExplicitZeroPricePublic,
                content_terms_form: None,
                reason: ContentTermsRejectionReason::AbsentTermsRecord,
            },
            PublishStageRefusalDetail::ContentTermsRejected {
                pricing_tier: CatalogPricingTier::ExplicitZeroPricePublic,
                content_terms_form: None,
                reason: ContentTermsRejectionReason::AbsentTermsRecord,
            },
        ),
    ];
    let settled_cases = [
        (
            PublishStageSettledRefusalDetail::ReplayedFailure {
                outcome: outcome.clone(),
            },
            PublishStageRefusalDetail::ReplayedFailure { outcome },
        ),
        (
            PublishStageSettledRefusalDetail::AlreadyClaimedSingleUseOutput,
            PublishStageRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let pre_observed: Vec<_> = pre_cases
        .into_iter()
        .map(|(narrowed, expected)| {
            let kind = narrowed.kind();
            let display = narrowed.to_string();
            let widened = narrowed.into_refusal_detail();
            (kind, display, widened, expected)
        })
        .collect();
    let settled_observed: Vec<_> = settled_cases
        .into_iter()
        .map(|(narrowed, expected)| {
            let kind = narrowed.kind();
            let display = narrowed.to_string();
            let widened = narrowed.into_refusal_detail();
            (kind, display, widened, expected)
        })
        .collect();

    // Assert
    for (kind, display, widened, expected) in pre_observed {
        assert_eq!(kind, expected.kind());
        assert_eq!(display, expected.to_string());
        assert_eq!(widened, expected);
    }
    for (kind, display, widened, expected) in settled_observed {
        assert_eq!(kind, expected.kind());
        assert_eq!(display, expected.to_string());
        assert_eq!(widened, expected);
    }
} // narrowed_refusal_details_project_kind_and_widen_verbatim
