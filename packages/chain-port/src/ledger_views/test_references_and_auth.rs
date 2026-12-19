//! Unit tests for `SettlementHeaderRoots`, `SettlementReference`, and `ReferenceTierInspectionView` (`LC-04`, `LC-06`, `LC04`).

use std::num::NonZeroU64;

use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::{DeploymentIdentityError, SettlementTierIdentifier};

use super::{
    ChainIdentifier, ChainLedgerViewError, ChainPqMultiRootHeaderParamsOverrides,
    ReferenceTierInspectionView, ReferenceTierInspectionViewConstructorParamsOverrides,
    SettlementHeaderRoots, SettlementHeaderRootsConstructorParams, SettlementHeaderRootsOverrides,
    SettlementReference, SettlementReferenceChainNarrowing,
    SettlementReferenceConstructorParamsOverrides, SettlementReferenceOverrides,
    ValidatedSettlementReferenceParamsOverrides, build_chain_pq_multi_root_header_params,
    build_reference_tier_inspection_view_constructor_params, build_settlement_header_roots,
    build_settlement_reference, build_settlement_reference_constructor_params,
    build_validated_settlement_reference_params,
};

/// Covers: LC-04, LC-06, LC04, BRANCH-SETTLEMENT-REFERENCE-REFUSE-ZERO-OR-MISMATCHED-ROOTS
/// Contract: SettlementHeaderRoots::try_new refuses any all-zero 32B or 64B header digest, and SettlementReference::try_new refuses zero chain_id_number, zero block_timestamp_unix_seconds, or chain_identifier disagreeing with header_roots.
/// Arrange: zeroed BaseEvm and ChainPqMultiRoot header parameters, plus SettlementReferenceConstructorParams with chain_id_number 0, timestamp 0, and ChainPq paired with BaseEvm header roots.
/// Act: invoke SettlementHeaderRoots::try_new and SettlementReference::try_new across all invalid cases.
/// Assert: zero digests fail with AllZeroHeaderDigest, zero chain ID fails with ZeroChainIdNumber, zero timestamp fails with ZeroTimestamp, and cross-chain roots fail with ChainIdentifierMismatch.
#[test]
fn settlement_header_roots_and_reference_refuse_zero_digests_ids_timestamps_and_chain_mismatch() {
    // Arrange
    let base_roots = build_settlement_header_roots(SettlementHeaderRootsOverrides::default());
    let zero_chain_id = build_settlement_reference_constructor_params(
        SettlementReferenceConstructorParamsOverrides {
            chain_id_number: Some(0),
            ..SettlementReferenceConstructorParamsOverrides::default()
        },
    );
    let zero_ts = build_settlement_reference_constructor_params(
        SettlementReferenceConstructorParamsOverrides {
            block_timestamp_unix_seconds: Some(0),
            ..SettlementReferenceConstructorParamsOverrides::default()
        },
    );
    let mismatched_chain = build_settlement_reference_constructor_params(
        SettlementReferenceConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            header_roots: Some(base_roots),
            ..SettlementReferenceConstructorParamsOverrides::default()
        },
    );

    // Act
    let base_zero_block =
        SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
            block_hash: [0_u8; 32],
            state_root: [0x22_u8; 32],
        });
    let pq_zero_witness = SettlementHeaderRoots::try_new(
        SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
            build_chain_pq_multi_root_header_params(ChainPqMultiRootHeaderParamsOverrides {
                witness_root_64b: Some([0_u8; 64]),
                ..ChainPqMultiRootHeaderParamsOverrides::default()
            }),
        )),
    );

    // Assert
    assert_eq!(
        base_zero_block,
        Err(ChainLedgerViewError::AllZeroHeaderDigest)
    );
    assert_eq!(
        pq_zero_witness,
        Err(ChainLedgerViewError::AllZeroHeaderDigest)
    );
    assert_eq!(
        SettlementReference::try_new(zero_chain_id),
        Err(ChainLedgerViewError::ZeroChainIdNumber)
    );
    assert_eq!(
        SettlementReference::try_new(zero_ts),
        Err(ChainLedgerViewError::ZeroTimestamp)
    );
    assert_eq!(
        SettlementReference::try_new(mismatched_chain),
        Err(ChainLedgerViewError::ChainIdentifierMismatch {
            expected: ChainIdentifier::ChainPq,
            actual: ChainIdentifier::Base,
        })
    );
} // settlement_header_roots_and_reference_refuse_zero_digests_ids_timestamps_and_chain_mismatch

/// Covers: LC-04, LC-06, LC04, BRANCH-SETTLEMENT-REFERENCE-VALID-AND-INFALLIBLE, BRANCH-SETTLEMENT-REFERENCE-AGE-CLOCK-REGRESSION, BRANCH-SETTLEMENT-REFERENCE-AGE-AND-TIER-CHECKS
/// Contract: SettlementReference::try_new and from_validated construct identical validated references, project CAIP-2 IDs and chain narrowings, evaluate satisfies_minimum_tier and has_reached_hard_destruction_tier, compute elapsed age via checked_sub, and refuse observations preceding block timestamp.
/// Arrange: Base Soft reference at height 1024 and timestamp 1_700_000_000, and ChainPq Hard reference built via from_validated.
/// Act: compare try_new vs from_validated, project caip2_chain_id and into_chain_narrowing, check tiers, and call age_seconds_at at 1_700_000_025 and regressed 1_699_999_999.
/// Assert: try_new equals from_validated, Base Soft satisfies Soft but not Hard, ChainPq Hard satisfies Hard destruction, elapsed age is Ok(25), and regressed timestamp returns Err(ObservationPrecedesReference).
#[test]
fn settlement_reference_validates_narrows_computes_age_and_refuses_clock_regression() {
    // Arrange
    let base_params = build_settlement_reference_constructor_params(
        SettlementReferenceConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            chain_id_number: Some(8_453),
            block_height: Some(1_024),
            settlement_tier: Some(SettlementTierIdentifier::Soft),
            block_timestamp_unix_seconds: Some(1_700_000_000),
            header_roots: None,
        },
    );
    let pq_roots = build_settlement_header_roots(SettlementHeaderRootsOverrides {
        params: Some(SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(
            Box::new(build_chain_pq_multi_root_header_params(
                ChainPqMultiRootHeaderParamsOverrides::default(),
            )),
        )),
    });
    let validated_base =
        build_validated_settlement_reference_params(ValidatedSettlementReferenceParamsOverrides {
            chain_id_number: NonZeroU64::new(8_453),
            block_height: Some(1_024),
            settlement_tier: Some(SettlementTierIdentifier::Soft),
            block_timestamp_unix_seconds: NonZeroU64::new(1_700_000_000),
            header_roots: Some(base_params.header_roots),
        });
    let validated_pq =
        build_validated_settlement_reference_params(ValidatedSettlementReferenceParamsOverrides {
            chain_id_number: NonZeroU64::new(9_001),
            block_height: Some(2_048),
            settlement_tier: Some(SettlementTierIdentifier::Hard),
            block_timestamp_unix_seconds: NonZeroU64::new(1_700_000_100),
            header_roots: Some(pq_roots),
        });

    // Act
    let base_ref = SettlementReference::try_new(base_params);
    let base_from_val = SettlementReference::from_validated(validated_base);
    let pq_from_val = SettlementReference::from_validated(validated_pq);
    let valid_age = base_from_val.age_seconds_at(1_700_000_025);
    let regressed_age = base_from_val.age_seconds_at(1_699_999_999);

    // Assert
    assert_eq!(base_ref, Ok(base_from_val));
    assert_eq!(
        base_from_val
            .caip2_chain_id()
            .map(|id| id.as_caip2_text().to_owned()),
        Ok("eip155:8453".to_owned())
    );
    assert!(base_from_val.satisfies_minimum_tier(SettlementTierIdentifier::Soft));
    assert!(!base_from_val.has_reached_hard_destruction_tier());
    assert!(pq_from_val.has_reached_hard_destruction_tier());
    assert_eq!(valid_age, Ok(25));
    assert_eq!(
        regressed_age,
        Err(ChainLedgerViewError::ObservationPrecedesReference {
            reference_unix_seconds: 1_700_000_000,
            observed_unix_seconds: 1_699_999_999,
        })
    );
    let base_narrowed = match base_from_val.into_chain_narrowing() {
        SettlementReferenceChainNarrowing::Base(narrowed) => {
            Some(narrowed.into_settlement_reference())
        }
        SettlementReferenceChainNarrowing::ChainPq(_) => None,
    };
    let pq_narrowed = match pq_from_val.into_chain_narrowing() {
        SettlementReferenceChainNarrowing::Base(_) => None,
        SettlementReferenceChainNarrowing::ChainPq(narrowed) => {
            Some(narrowed.into_settlement_reference())
        }
    };
    assert_eq!(base_narrowed, Some(base_from_val));
    assert_eq!(pq_narrowed, Some(pq_from_val));
} // settlement_reference_validates_narrows_computes_age_and_refuses_clock_regression

/// Covers: LC-04, BRANCH-REFERENCE-TIER-INSPECTION-REFUSE-PRICING-FLOOR-OR-HARD-MISMATCH, BRANCH-REFERENCE-TIER-INSPECTION-VALID
/// Contract: ReferenceTierInspectionView::try_new enforces Soft minimum tier on priced deployments, non-weakening local tier floors, Hard destruction reference bounds, 1..=86_400 tau_soft_seconds, and derives effective_read_tier and is_within_tau_soft.
/// Arrange: valid priced Hard-floor ReferenceTierInspectionViewConstructorParams plus invalid Included-priced, zero-tau, weaker-local-floor, insufficient-read-tier, and Soft-destruction-reference variants.
/// Act: invoke ReferenceTierInspectionView::try_new on the valid and invalid parameter sets.
/// Assert: valid inspection derives effective_read_tier == Hard, reference_age_seconds == 400, and is_within_tau_soft == false (400 > 300), while each invalid case fails closed with its exact ChainLedgerViewError.
#[test]
fn reference_tier_inspection_enforces_pricing_floor_hard_destruction_and_tau_soft_freshness() {
    // Arrange
    let hard_ref = build_settlement_reference(SettlementReferenceOverrides {
        block_height: Some(500),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        block_timestamp_unix_seconds: Some(1_700_000_000),
        ..SettlementReferenceOverrides::default()
    });
    let soft_ref = build_settlement_reference(SettlementReferenceOverrides {
        block_height: Some(500),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(1_700_000_000),
        ..SettlementReferenceOverrides::default()
    });
    let higher_hard_ref = build_settlement_reference(SettlementReferenceOverrides {
        block_height: Some(600),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        block_timestamp_unix_seconds: Some(1_700_000_000),
        ..SettlementReferenceOverrides::default()
    });
    let valid_params = build_reference_tier_inspection_view_constructor_params(
        ReferenceTierInspectionViewConstructorParamsOverrides {
            is_priced: Some(true),
            declared_minimum_tier: Some(SettlementTierIdentifier::Soft),
            stricter_local_tier_floor: Some(Some(SettlementTierIdentifier::Hard)),
            read_reference: Some(hard_ref),
            hard_destruction_reference: Some(Some(hard_ref)),
            tau_soft_seconds: Some(300),
            observed_at_unix_seconds: Some(1_700_000_400),
        },
    );
    let priced_included = build_reference_tier_inspection_view_constructor_params(
        ReferenceTierInspectionViewConstructorParamsOverrides {
            is_priced: Some(true),
            declared_minimum_tier: Some(SettlementTierIdentifier::Included),
            ..ReferenceTierInspectionViewConstructorParamsOverrides::default()
        },
    );
    let zero_tau = build_reference_tier_inspection_view_constructor_params(
        ReferenceTierInspectionViewConstructorParamsOverrides {
            tau_soft_seconds: Some(0),
            ..ReferenceTierInspectionViewConstructorParamsOverrides::default()
        },
    );
    let weaker_floor = build_reference_tier_inspection_view_constructor_params(
        ReferenceTierInspectionViewConstructorParamsOverrides {
            is_priced: Some(false),
            declared_minimum_tier: Some(SettlementTierIdentifier::Soft),
            stricter_local_tier_floor: Some(Some(SettlementTierIdentifier::Included)),
            ..ReferenceTierInspectionViewConstructorParamsOverrides::default()
        },
    );
    let insufficient_read = build_reference_tier_inspection_view_constructor_params(
        ReferenceTierInspectionViewConstructorParamsOverrides {
            declared_minimum_tier: Some(SettlementTierIdentifier::Hard),
            read_reference: Some(soft_ref),
            ..ReferenceTierInspectionViewConstructorParamsOverrides::default()
        },
    );
    let soft_destruction = build_reference_tier_inspection_view_constructor_params(
        ReferenceTierInspectionViewConstructorParamsOverrides {
            read_reference: Some(hard_ref),
            hard_destruction_reference: Some(Some(soft_ref)),
            ..ReferenceTierInspectionViewConstructorParamsOverrides::default()
        },
    );
    let ahead_destruction = build_reference_tier_inspection_view_constructor_params(
        ReferenceTierInspectionViewConstructorParamsOverrides {
            read_reference: Some(hard_ref),
            hard_destruction_reference: Some(Some(higher_hard_ref)),
            ..ReferenceTierInspectionViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let valid = ReferenceTierInspectionView::try_new(valid_params);

    // Assert
    assert_eq!(
        valid
            .as_ref()
            .map(ReferenceTierInspectionView::effective_read_tier),
        Ok(SettlementTierIdentifier::Hard)
    );
    assert_eq!(
        valid
            .as_ref()
            .map(ReferenceTierInspectionView::reference_age_seconds),
        Ok(400)
    );
    assert_eq!(
        valid
            .as_ref()
            .map(ReferenceTierInspectionView::is_within_tau_soft),
        Ok(false)
    );
    assert_eq!(
        ReferenceTierInspectionView::try_new(priced_included),
        Err(ChainLedgerViewError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            }
        ))
    );
    assert_eq!(
        ReferenceTierInspectionView::try_new(zero_tau),
        Err(ChainLedgerViewError::InvalidFreshnessWindowSeconds {
            actual_seconds: 0,
            max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        ReferenceTierInspectionView::try_new(weaker_floor),
        Err(ChainLedgerViewError::StricterFloorBelowDeclaredMinimum {
            declared_minimum: SettlementTierIdentifier::Soft,
            local_floor: SettlementTierIdentifier::Included,
        })
    );
    assert_eq!(
        ReferenceTierInspectionView::try_new(insufficient_read),
        Err(ChainLedgerViewError::InsufficientSettlementTier {
            required_minimum: SettlementTierIdentifier::Hard,
            actual_tier: SettlementTierIdentifier::Soft,
        })
    );
    assert_eq!(
        ReferenceTierInspectionView::try_new(soft_destruction),
        Err(ChainLedgerViewError::InvalidHardDestructionReference)
    );
    assert_eq!(
        ReferenceTierInspectionView::try_new(ahead_destruction),
        Err(ChainLedgerViewError::InvalidHardDestructionReference)
    );
} // reference_tier_inspection_enforces_pricing_floor_hard_destruction_and_tau_soft_freshness
