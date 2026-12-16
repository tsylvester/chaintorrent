//! Unit tests for closed domain and policy identifiers and settlement-tier pricing and minimum-finality checks.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use super::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, ContentTermsPolicyIdentifier,
    DeploymentIdFormDescriptor, DeploymentIdentityConformanceCheck, DeploymentIdentityDomain,
    DeploymentIdentityEncodingVersion, DeploymentIdentityError, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor, PaymentAssetIdFormDescriptor,
    PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};

/// Covers: IC-05@v3, LC-04@v2, LC-10@v2, LI-01@v2, XA-01@v2, BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2, BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE@v2
/// Contract: every closed variant of DeploymentIdentityDomain, DeploymentIdentityEncodingVersion, SettlementTierIdentifier, PaymentAssetKindIdentifier, and ContentTermsPolicyIdentifier maps to a distinct lowercase snake-case spelling and distinct nonzero wire code.
/// Arrange: ALL slices of DeploymentIdentityDomain (13), DeploymentIdentityEncodingVersion (1), SettlementTierIdentifier (4), PaymentAssetKindIdentifier (2), and ContentTermsPolicyIdentifier (2).
/// Act: collect name() spellings and wire_code() values across all five closed identifier sets.
/// Assert: every set has exact distinct canonical lowercase snake-case spellings, unique nonzero contiguous wire codes 1..=N, and SettlementTierIdentifier ordering Included < Soft < Hard < Settled.
#[test]
fn closed_domain_and_policy_identifiers_expose_distinct_spellings_and_nonzero_wire_codes() {
    // Arrange
    let domains = DeploymentIdentityDomain::ALL;
    let versions = DeploymentIdentityEncodingVersion::ALL;
    let tiers = SettlementTierIdentifier::ALL;
    let asset_kinds = PaymentAssetKindIdentifier::ALL;
    let policies = ContentTermsPolicyIdentifier::ALL;

    // Act
    let domain_names: Vec<&'static str> = domains.into_iter().map(|v| v.name()).collect();
    let unique_domain_names: BTreeSet<&'static str> = domain_names.iter().copied().collect();
    let domain_codes: Vec<u8> = domains.into_iter().map(|v| v.wire_code()).collect();
    let version_names: Vec<&'static str> = versions.into_iter().map(|v| v.name()).collect();
    let version_codes: Vec<u8> = versions.into_iter().map(|v| v.wire_code()).collect();
    let tier_names: Vec<&'static str> = tiers.into_iter().map(|v| v.name()).collect();
    let tier_codes: Vec<u8> = tiers.into_iter().map(|v| v.wire_code()).collect();
    let kind_names: Vec<&'static str> = asset_kinds.into_iter().map(|v| v.name()).collect();
    let kind_codes: Vec<u8> = asset_kinds.into_iter().map(|v| v.wire_code()).collect();
    let policy_names: Vec<&'static str> = policies.into_iter().map(|v| v.name()).collect();
    let policy_codes: Vec<u8> = policies.into_iter().map(|v| v.wire_code()).collect();

    // Assert
    assert_eq!(unique_domain_names.len(), 13);
    assert_eq!(
        domain_names,
        vec![
            "domain",
            "encoding_version",
            "settlement_tier",
            "payment_asset_kind",
            "content_terms_policy",
            "deployment_id_form",
            "compatibility_suite_id_form",
            "parameter_set_digest_form",
            "principal_id_form",
            "entitlement_id_form",
            "interval_index_form",
            "payment_asset_id_form",
            "content_terms_form",
        ]
    );
    assert_eq!(domain_codes, (1_u8..=13_u8).collect::<Vec<u8>>());
    assert_eq!(version_names, vec!["v1"]);
    assert_eq!(version_codes, vec![1_u8]);
    assert_eq!(tier_names, vec!["included", "soft", "hard", "settled"]);
    assert_eq!(tier_codes, vec![1_u8, 2_u8, 3_u8, 4_u8]);
    assert!(SettlementTierIdentifier::Included < SettlementTierIdentifier::Soft);
    assert!(SettlementTierIdentifier::Soft < SettlementTierIdentifier::Hard);
    assert!(SettlementTierIdentifier::Hard < SettlementTierIdentifier::Settled);
    assert_eq!(kind_names, vec!["native", "contract_asset"]);
    assert_eq!(kind_codes, vec![1_u8, 2_u8]);
    assert_eq!(
        policy_names,
        vec!["rights_holder_terms", "project_package_terms"]
    );
    assert_eq!(policy_codes, vec![1_u8, 2_u8]);
} // closed_domain_and_policy_identifiers_expose_distinct_spellings_and_nonzero_wire_codes

/// Covers: IC-05@v3, LC-04@v2, LC-10@v2, LI-01@v2, XA-01@v2, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2
/// Contract: try_from_name (and TryFrom<&str>) plus try_from_wire_code (and TryFrom<u8>) admit every declared variant across all five closed domain, version, and policy identifiers.
/// Arrange: ALL slices of DeploymentIdentityDomain, DeploymentIdentityEncodingVersion, SettlementTierIdentifier, PaymentAssetKindIdentifier, and ContentTermsPolicyIdentifier.
/// Act: round-trip each variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every boundary admission returns Ok(variant).
#[test]
fn closed_domain_and_policy_identifiers_admit_every_known_name_and_wire_code() {
    // Arrange
    let domains = DeploymentIdentityDomain::ALL;
    let versions = DeploymentIdentityEncodingVersion::ALL;
    let tiers = SettlementTierIdentifier::ALL;
    let asset_kinds = PaymentAssetKindIdentifier::ALL;
    let policies = ContentTermsPolicyIdentifier::ALL;

    // Act
    let domain_admissions = domains.map(|variant| {
        (
            variant,
            DeploymentIdentityDomain::try_from_name(variant.name()),
            DeploymentIdentityDomain::try_from(variant.name()),
            DeploymentIdentityDomain::try_from_wire_code(variant.wire_code()),
            DeploymentIdentityDomain::try_from(variant.wire_code()),
        )
    });
    let version_admissions = versions.map(|variant| {
        (
            variant,
            DeploymentIdentityEncodingVersion::try_from_name(variant.name()),
            DeploymentIdentityEncodingVersion::try_from(variant.name()),
            DeploymentIdentityEncodingVersion::try_from_wire_code(variant.wire_code()),
            DeploymentIdentityEncodingVersion::try_from(variant.wire_code()),
        )
    });
    let tier_admissions = tiers.map(|variant| {
        (
            variant,
            SettlementTierIdentifier::try_from_name(variant.name()),
            SettlementTierIdentifier::try_from(variant.name()),
            SettlementTierIdentifier::try_from_wire_code(variant.wire_code()),
            SettlementTierIdentifier::try_from(variant.wire_code()),
        )
    });
    let kind_admissions = asset_kinds.map(|variant| {
        (
            variant,
            PaymentAssetKindIdentifier::try_from_name(variant.name()),
            PaymentAssetKindIdentifier::try_from(variant.name()),
            PaymentAssetKindIdentifier::try_from_wire_code(variant.wire_code()),
            PaymentAssetKindIdentifier::try_from(variant.wire_code()),
        )
    });
    let policy_admissions = policies.map(|variant| {
        (
            variant,
            ContentTermsPolicyIdentifier::try_from_name(variant.name()),
            ContentTermsPolicyIdentifier::try_from(variant.name()),
            ContentTermsPolicyIdentifier::try_from_wire_code(variant.wire_code()),
            ContentTermsPolicyIdentifier::try_from(variant.wire_code()),
        )
    });

    // Assert
    for (variant, by_name, try_name, by_code, try_code) in domain_admissions {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    for (variant, by_name, try_name, by_code, try_code) in version_admissions {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    for (variant, by_name, try_name, by_code, try_code) in tier_admissions {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    for (variant, by_name, try_name, by_code, try_code) in kind_admissions {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    for (variant, by_name, try_name, by_code, try_code) in policy_admissions {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
} // closed_domain_and_policy_identifiers_admit_every_known_name_and_wire_code

/// Covers: LC-04@v2, LC-10@v2, LI-01@v2, XA-01@v2, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2
/// Contract: try_from_name and try_from_wire_code refuse unrecognized spellings and zero/out-of-range wire codes with typed domain-scoped errors.
/// Arrange: unrecognized spellings ("unknown_domain", "v2", "SOFT", "erc20", "") and invalid wire codes (0, 14, 2, 5, 3, 255) across the five closed identifiers.
/// Act: invoke try_from_name and try_from_wire_code on each invalid input.
/// Assert: each call returns exact Err(UnknownIdentifierName) or Err(UnknownWireCode) naming the owning DeploymentIdentityDomain.
#[test]
fn closed_domain_and_policy_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_domain_name = "unknown_domain";
    let bad_version_name = "v2";
    let bad_tier_name = "SOFT";
    let bad_kind_name = "erc20";
    let bad_policy_name = "";

    // Act
    let domain_name_err = DeploymentIdentityDomain::try_from_name(bad_domain_name);
    let version_name_err = DeploymentIdentityEncodingVersion::try_from_name(bad_version_name);
    let tier_name_err = SettlementTierIdentifier::try_from_name(bad_tier_name);
    let kind_name_err = PaymentAssetKindIdentifier::try_from_name(bad_kind_name);
    let policy_name_err = ContentTermsPolicyIdentifier::try_from_name(bad_policy_name);
    let domain_zero_err = DeploymentIdentityDomain::try_from_wire_code(0);
    let domain_high_err = DeploymentIdentityDomain::try_from_wire_code(14);
    let version_zero_err = DeploymentIdentityEncodingVersion::try_from_wire_code(0);
    let version_high_err = DeploymentIdentityEncodingVersion::try_from_wire_code(2);
    let tier_zero_err = SettlementTierIdentifier::try_from_wire_code(0);
    let tier_high_err = SettlementTierIdentifier::try_from_wire_code(5);
    let kind_high_err = PaymentAssetKindIdentifier::try_from_wire_code(3);
    let policy_high_err = ContentTermsPolicyIdentifier::try_from_wire_code(u8::MAX);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        version_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::EncodingVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        tier_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::SettlementTier,
            unrecognized_name: "SOFT".to_owned(),
        })
    );
    assert_eq!(
        kind_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::PaymentAssetKind,
            unrecognized_name: "erc20".to_owned(),
        })
    );
    assert_eq!(
        policy_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::ContentTermsPolicy,
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        domain_zero_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        domain_high_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::Domain,
            wire_code: 14,
        })
    );
    assert_eq!(
        version_zero_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::EncodingVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        version_high_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::EncodingVersion,
            wire_code: 2,
        })
    );
    assert_eq!(
        tier_zero_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::SettlementTier,
            wire_code: 0,
        })
    );
    assert_eq!(
        tier_high_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::SettlementTier,
            wire_code: 5,
        })
    );
    assert_eq!(
        kind_high_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::PaymentAssetKind,
            wire_code: 3,
        })
    );
    assert_eq!(
        policy_high_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::ContentTermsPolicy,
            wire_code: u8::MAX,
        })
    );
} // closed_domain_and_policy_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: LC-04@v2, BRANCH-SETTLEMENT-TIER-SATISFIES-MINIMUM, BRANCH-SETTLEMENT-TIER-BELOW-MINIMUM, BRANCH-SETTLEMENT-TIER-PRICED-INCLUDED-REFUSAL, BRANCH-SETTLEMENT-TIER-PRICING-ADMITTED
/// Contract: SettlementTierIdentifier::satisfies_minimum compares finality depth by wire_code ordering and validate_for_deployment_pricing refuses Included on priced deployments while admitting Soft..=Settled and all unpriced tiers.
/// Arrange: exhaustive 4x4 tier-comparison pairs and 8 (tier, is_priced) deployment pricing postures.
/// Act: evaluate satisfies_minimum across all 16 pairs and validate_for_deployment_pricing across all 8 pricing cases.
/// Assert: satisfies_minimum equals (actual >= minimum), priced Included fails with PricedDeploymentRequiresSoftOrHigherTier, and all other 7 pricing cases return Ok(tier).
#[test]
fn settlement_tier_enforces_minimum_finality_depth_and_priced_deployment_soft_floor() {
    // Arrange
    let all_tiers = SettlementTierIdentifier::ALL;
    let pricing_cases = [
        // BRANCH-SETTLEMENT-TIER-PRICED-INCLUDED-REFUSAL
        (
            "priced_included_refused",
            SettlementTierIdentifier::Included,
            true,
            Err(
                DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                    attempted_tier: SettlementTierIdentifier::Included,
                },
            ),
        ),
        // BRANCH-SETTLEMENT-TIER-PRICING-ADMITTED
        (
            "priced_soft_admitted",
            SettlementTierIdentifier::Soft,
            true,
            Ok(SettlementTierIdentifier::Soft),
        ),
        (
            "priced_hard_admitted",
            SettlementTierIdentifier::Hard,
            true,
            Ok(SettlementTierIdentifier::Hard),
        ),
        (
            "priced_settled_admitted",
            SettlementTierIdentifier::Settled,
            true,
            Ok(SettlementTierIdentifier::Settled),
        ),
        (
            "unpriced_included_admitted",
            SettlementTierIdentifier::Included,
            false,
            Ok(SettlementTierIdentifier::Included),
        ),
        (
            "unpriced_soft_admitted",
            SettlementTierIdentifier::Soft,
            false,
            Ok(SettlementTierIdentifier::Soft),
        ),
        (
            "unpriced_hard_admitted",
            SettlementTierIdentifier::Hard,
            false,
            Ok(SettlementTierIdentifier::Hard),
        ),
        (
            "unpriced_settled_admitted",
            SettlementTierIdentifier::Settled,
            false,
            Ok(SettlementTierIdentifier::Settled),
        ),
    ];

    // Act
    let minimum_comparisons: Vec<_> = all_tiers
        .into_iter()
        .flat_map(|actual| {
            all_tiers
                .into_iter()
                .map(move |minimum| (actual, minimum, actual.satisfies_minimum(minimum)))
        })
        .collect();
    let pricing_outcomes = pricing_cases.map(|(case_name, tier, is_priced, expected)| {
        (
            case_name,
            tier.validate_for_deployment_pricing(is_priced),
            expected,
        )
    });

    // Assert
    for (actual, minimum, satisfies) in minimum_comparisons {
        // BRANCH-SETTLEMENT-TIER-SATISFIES-MINIMUM / BRANCH-SETTLEMENT-TIER-BELOW-MINIMUM
        assert_eq!(
            satisfies,
            actual >= minimum,
            "tier {actual:?} vs minimum {minimum:?}"
        );
    }
    for (case_name, actual, expected) in pricing_outcomes {
        assert_eq!(actual, expected, "case failed: {case_name}");
    }
} // settlement_tier_enforces_minimum_finality_depth_and_priced_deployment_soft_floor

/// Covers: IC-05@v3, XA-01@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in deployment_identity derives total Ord matching its ALL slice and ascending wire_code order.
/// Arrange: ALL slices of all five domain/version/policy identifiers, all eight form descriptors, and DeploymentIdentityConformanceCheck.
/// Act: verify strict ascending Ord and wire_code windows on each ALL slice and collect reversed slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] (and wire_code(w[0]) < wire_code(w[1])) and every BTreeSet matches ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    fn has_ascending_ord_and_code<T: Copy + Ord>(all: &[T], code: fn(T) -> u8) -> bool {
        all.windows(2)
            .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
    }

    fn reversed_btreeset_order<T: Copy + Ord>(all: &[T]) -> Vec<T> {
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        set.into_iter().collect()
    }

    // Arrange
    let domains = DeploymentIdentityDomain::ALL;
    let versions = DeploymentIdentityEncodingVersion::ALL;
    let tiers = SettlementTierIdentifier::ALL;
    let asset_kinds = PaymentAssetKindIdentifier::ALL;
    let policies = ContentTermsPolicyIdentifier::ALL;
    let dep_forms = DeploymentIdFormDescriptor::ALL;
    let suite_forms = CompatibilitySuiteIdFormDescriptor::ALL;
    let param_forms = ParameterSetDigestFormDescriptor::ALL;
    let principal_forms = PrincipalIdFormDescriptor::ALL;
    let entitlement_forms = EntitlementIdFormDescriptor::ALL;
    let interval_forms = IntervalIndexFormDescriptor::ALL;
    let payment_forms = PaymentAssetIdFormDescriptor::ALL;
    let terms_forms = ContentTermsFormDescriptor::ALL;
    let conformance_checks = DeploymentIdentityConformanceCheck::ALL;

    // Act
    let ascending_windows = [
        has_ascending_ord_and_code(&domains, DeploymentIdentityDomain::wire_code),
        has_ascending_ord_and_code(&versions, DeploymentIdentityEncodingVersion::wire_code),
        has_ascending_ord_and_code(&tiers, SettlementTierIdentifier::wire_code),
        has_ascending_ord_and_code(&asset_kinds, PaymentAssetKindIdentifier::wire_code),
        has_ascending_ord_and_code(&policies, ContentTermsPolicyIdentifier::wire_code),
        has_ascending_ord_and_code(&dep_forms, DeploymentIdFormDescriptor::wire_code),
        has_ascending_ord_and_code(&suite_forms, CompatibilitySuiteIdFormDescriptor::wire_code),
        has_ascending_ord_and_code(&param_forms, ParameterSetDigestFormDescriptor::wire_code),
        has_ascending_ord_and_code(&principal_forms, PrincipalIdFormDescriptor::wire_code),
        has_ascending_ord_and_code(&entitlement_forms, EntitlementIdFormDescriptor::wire_code),
        has_ascending_ord_and_code(&interval_forms, IntervalIndexFormDescriptor::wire_code),
        has_ascending_ord_and_code(&payment_forms, PaymentAssetIdFormDescriptor::wire_code),
        has_ascending_ord_and_code(&terms_forms, ContentTermsFormDescriptor::wire_code),
        conformance_checks.windows(2).all(|w| w[0] < w[1]),
    ];
    let domains_ordered: Vec<DeploymentIdentityDomain> = reversed_btreeset_order(&domains);
    let versions_ordered: Vec<DeploymentIdentityEncodingVersion> =
        reversed_btreeset_order(&versions);
    let tiers_ordered: Vec<SettlementTierIdentifier> = reversed_btreeset_order(&tiers);
    let asset_kinds_ordered: Vec<PaymentAssetKindIdentifier> =
        reversed_btreeset_order(&asset_kinds);
    let policies_ordered: Vec<ContentTermsPolicyIdentifier> = reversed_btreeset_order(&policies);
    let dep_forms_ordered: Vec<DeploymentIdFormDescriptor> = reversed_btreeset_order(&dep_forms);
    let suite_forms_ordered: Vec<CompatibilitySuiteIdFormDescriptor> =
        reversed_btreeset_order(&suite_forms);
    let param_forms_ordered: Vec<ParameterSetDigestFormDescriptor> =
        reversed_btreeset_order(&param_forms);
    let principal_forms_ordered: Vec<PrincipalIdFormDescriptor> =
        reversed_btreeset_order(&principal_forms);
    let entitlement_forms_ordered: Vec<EntitlementIdFormDescriptor> =
        reversed_btreeset_order(&entitlement_forms);
    let interval_forms_ordered: Vec<IntervalIndexFormDescriptor> =
        reversed_btreeset_order(&interval_forms);
    let payment_forms_ordered: Vec<PaymentAssetIdFormDescriptor> =
        reversed_btreeset_order(&payment_forms);
    let terms_forms_ordered: Vec<ContentTermsFormDescriptor> =
        reversed_btreeset_order(&terms_forms);
    let checks_ordered: Vec<DeploymentIdentityConformanceCheck> =
        reversed_btreeset_order(&conformance_checks);

    // Assert
    assert_eq!(ascending_windows, [true; 14]);
    assert_eq!(domains_ordered, domains);
    assert_eq!(versions_ordered, versions);
    assert_eq!(tiers_ordered, tiers);
    assert_eq!(asset_kinds_ordered, asset_kinds);
    assert_eq!(policies_ordered, policies);
    assert_eq!(dep_forms_ordered, dep_forms);
    assert_eq!(suite_forms_ordered, suite_forms);
    assert_eq!(param_forms_ordered, param_forms);
    assert_eq!(principal_forms_ordered, principal_forms);
    assert_eq!(entitlement_forms_ordered, entitlement_forms);
    assert_eq!(interval_forms_ordered, interval_forms);
    assert_eq!(payment_forms_ordered, payment_forms);
    assert_eq!(terms_forms_ordered, terms_forms);
    assert_eq!(checks_ordered, conformance_checks);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
