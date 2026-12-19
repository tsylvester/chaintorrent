//! Unit tests for closed declaration identifiers and canonical closed-set ordering.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use kem_port::declaration::KemIdentifier;

use super::{
    C12MpCat5DeclarationConstructorParamsOverrides, C12MpCat5DeclarationDomain,
    C12MpCat5DeclarationError, C12MpCat5InnerFamily,
    C12MpCat5InnerSelectionsConstructorParamsOverrides, ResolveC12MpCat5DeclarationDepsOverrides,
    ResolveC12MpCat5DeclarationParamsOverrides, ResolveC12MpCat5DeclarationPayloadOverrides,
    ResolveC12MpCat5DeclarationSuccessReturnOverrides, build_c12_mp_cat5_declaration,
    build_c12_mp_cat5_inner_selections, build_resolve_c12_mp_cat5_declaration_deps,
    build_resolve_c12_mp_cat5_declaration_params, build_resolve_c12_mp_cat5_declaration_payload,
    build_resolve_c12_mp_cat5_declaration_success_return,
};

/// Covers: CR-08, BRANCH-DECLARATION-IDENTIFIER-SPELLING, BRANCH-DECLARATION-IDENTIFIER-WIRE-CODE
/// Contract: C12MpCat5DeclarationDomain and C12MpCat5InnerFamily map every variant in ALL to a distinct canonical lowercase snake-case spelling and distinct nonzero u8 wire code starting at 1_u8, with zero pairing, hash-to-scalar, or store inner family variant.
/// Arrange: C12MpCat5DeclarationDomain::ALL and C12MpCat5InnerFamily::ALL slices.
/// Act: project name() and wire_code() over every closed variant in both ALL slices.
/// Assert: domain spellings equal ["domain", "inner_family"] with wire codes [1, 2], inner-family spellings equal ["entropy_port", "hashing_port", "kdf_port"] with wire codes [1, 2, 3], and 0_u8 is absent from both ALL slices.
#[test]
fn declaration_domain_and_inner_family_expose_distinct_canonical_spellings_and_wire_codes() {
    // Arrange
    let domains = C12MpCat5DeclarationDomain::ALL;
    let inner_families = C12MpCat5InnerFamily::ALL;

    // Act
    let domain_names = domains.map(C12MpCat5DeclarationDomain::name);
    let domain_codes = domains.map(C12MpCat5DeclarationDomain::wire_code);
    let family_names = inner_families.map(C12MpCat5InnerFamily::name);
    let family_codes = inner_families.map(C12MpCat5InnerFamily::wire_code);

    // Assert
    assert_eq!(domain_names, ["domain", "inner_family"]);
    assert_eq!(domain_codes, [1_u8, 2_u8]);
    assert!(!domain_codes.contains(&0_u8));
    assert_eq!(family_names, ["entropy_port", "hashing_port", "kdf_port"]);
    assert_eq!(family_codes, [1_u8, 2_u8, 3_u8]);
    assert!(!family_codes.contains(&0_u8));
} // declaration_domain_and_inner_family_expose_distinct_canonical_spellings_and_wire_codes

/// Covers: CR-08, BRANCH-DECLARATION-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DECLARATION-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every closed spelling and nonzero wire code in C12MpCat5DeclarationDomain::ALL and C12MpCat5InnerFamily::ALL onto its owning variant while refusing distinct boundary spellings from aliasing.
/// Arrange: canonical (name, wire_code, expected_variant) tables for C12MpCat5DeclarationDomain and C12MpCat5InnerFamily.
/// Act: invoke try_from_name, TryFrom::<&str>::try_from, try_from_wire_code, and TryFrom::<u8>::try_from on every row.
/// Assert: every admission call returns Ok(expected_variant) and distinct variants never collide.
#[test]
fn declaration_domain_and_inner_family_admit_known_names_and_wire_codes_via_try_from() {
    // Arrange
    let domain_cases = [
        ("domain", 1_u8, C12MpCat5DeclarationDomain::Domain),
        (
            "inner_family",
            2_u8,
            C12MpCat5DeclarationDomain::InnerFamily,
        ),
    ];
    let family_cases = [
        ("entropy_port", 1_u8, C12MpCat5InnerFamily::Entropy),
        ("hashing_port", 2_u8, C12MpCat5InnerFamily::Hashing),
        ("kdf_port", 3_u8, C12MpCat5InnerFamily::Kdf),
    ];

    // Act & Assert
    for (spelling, code, expected) in domain_cases {
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from_name(spelling),
            Ok(expected),
            "domain try_from_name failed for {spelling}"
        );
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from(spelling),
            Ok(expected),
            "domain TryFrom<&str> failed for {spelling}"
        );
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from_wire_code(code),
            Ok(expected),
            "domain try_from_wire_code failed for {code}"
        );
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from(code),
            Ok(expected),
            "domain TryFrom<u8> failed for {code}"
        );
    }

    for (spelling, code, expected) in family_cases {
        assert_eq!(
            C12MpCat5InnerFamily::try_from_name(spelling),
            Ok(expected),
            "inner family try_from_name failed for {spelling}"
        );
        assert_eq!(
            C12MpCat5InnerFamily::try_from(spelling),
            Ok(expected),
            "inner family TryFrom<&str> failed for {spelling}"
        );
        assert_eq!(
            C12MpCat5InnerFamily::try_from_wire_code(code),
            Ok(expected),
            "inner family try_from_wire_code failed for {code}"
        );
        assert_eq!(
            C12MpCat5InnerFamily::try_from(code),
            Ok(expected),
            "inner family TryFrom<u8> failed for {code}"
        );
    }
} // declaration_domain_and_inner_family_admit_known_names_and_wire_codes_via_try_from

/// Covers: CR-08, BRANCH-DECLARATION-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DECLARATION-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unrecognized spellings (including empty text, non-canonical casing, and pairing/scalar/store family names) and unrecognized wire codes (including reserved 0_u8 and out-of-range codes) fail closed with UnknownIdentifierName and UnknownWireCode under the target enum's C12MpCat5DeclarationDomain.
/// Arrange: tables of invalid domain and inner-family boundary texts and invalid wire codes alongside valid counterfactuals ("domain", "entropy_port", 1_u8).
/// Act: evaluate try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid counterfactuals and every invalid row.
/// Assert: valid counterfactuals succeed while every invalid text returns Err(UnknownIdentifierName) and every invalid wire code returns Err(UnknownWireCode).
#[test]
fn declaration_domain_and_inner_family_refuse_unknown_names_and_wire_codes_closed() {
    // Arrange
    let invalid_domain_names = ["", "DOMAIN", "InnerFamily", " domain", "kem_port"];
    let invalid_family_names = [
        "",
        "ENTROPY_PORT",
        "pairing_capability",
        "hash_to_scalar_capability",
        "idempotency_store_port",
    ];
    let invalid_domain_codes = [0_u8, 3_u8, u8::MAX];
    let invalid_family_codes = [0_u8, 4_u8, u8::MAX];

    // Act & Assert
    assert_eq!(
        C12MpCat5DeclarationDomain::try_from_name("domain"),
        Ok(C12MpCat5DeclarationDomain::Domain)
    );
    assert_eq!(
        C12MpCat5InnerFamily::try_from_name("entropy_port"),
        Ok(C12MpCat5InnerFamily::Entropy)
    );
    assert_eq!(
        C12MpCat5DeclarationDomain::try_from_wire_code(1_u8),
        Ok(C12MpCat5DeclarationDomain::Domain)
    );
    assert_eq!(
        C12MpCat5InnerFamily::try_from_wire_code(1_u8),
        Ok(C12MpCat5InnerFamily::Entropy)
    );

    for bad_name in invalid_domain_names {
        let expected = Err(C12MpCat5DeclarationError::UnknownIdentifierName {
            domain: C12MpCat5DeclarationDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        });
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from_name(bad_name),
            expected,
            "domain try_from_name must refuse '{bad_name}'"
        );
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from(bad_name),
            expected,
            "domain TryFrom<&str> must refuse '{bad_name}'"
        );
    }

    for bad_name in invalid_family_names {
        let expected = Err(C12MpCat5DeclarationError::UnknownIdentifierName {
            domain: C12MpCat5DeclarationDomain::InnerFamily,
            unrecognized_name: bad_name.to_owned(),
        });
        assert_eq!(
            C12MpCat5InnerFamily::try_from_name(bad_name),
            expected,
            "inner family try_from_name must refuse '{bad_name}'"
        );
        assert_eq!(
            C12MpCat5InnerFamily::try_from(bad_name),
            expected,
            "inner family TryFrom<&str> must refuse '{bad_name}'"
        );
    }

    for bad_code in invalid_domain_codes {
        let expected = Err(C12MpCat5DeclarationError::UnknownWireCode {
            domain: C12MpCat5DeclarationDomain::Domain,
            wire_code: bad_code,
        });
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from_wire_code(bad_code),
            expected,
            "domain try_from_wire_code must refuse {bad_code}"
        );
        assert_eq!(
            C12MpCat5DeclarationDomain::try_from(bad_code),
            expected,
            "domain TryFrom<u8> must refuse {bad_code}"
        );
    }

    for bad_code in invalid_family_codes {
        let expected = Err(C12MpCat5DeclarationError::UnknownWireCode {
            domain: C12MpCat5DeclarationDomain::InnerFamily,
            wire_code: bad_code,
        });
        assert_eq!(
            C12MpCat5InnerFamily::try_from_wire_code(bad_code),
            expected,
            "inner family try_from_wire_code must refuse {bad_code}"
        );
        assert_eq!(
            C12MpCat5InnerFamily::try_from(bad_code),
            expected,
            "inner family TryFrom<u8> must refuse {bad_code}"
        );
    }
} // declaration_domain_and_inner_family_refuse_unknown_names_and_wire_codes_closed

/// Covers: CR-08, BRANCH-CLOSED-SET-ORDER
/// Contract: derived PartialOrd and Ord order C12MpCat5DeclarationDomain and C12MpCat5InnerFamily strictly in declaration and ascending wire_code order matching their ALL slices, and order C12MpCat5InnerSelections, C12MpCat5Declaration, ResolveC12MpCat5DeclarationDeps, ResolveC12MpCat5DeclarationParams, ResolveC12MpCat5DeclarationPayload, and ResolveC12MpCat5DeclarationSuccessReturn deterministically in BTreeSet.
/// Arrange: reversed and duplicate domain, inner-family, and params sequences plus built inner-selections, declaration, deps, payload, and success-return fixtures.
/// Act: compare adjacent ALL slices andwire_code values, collect reversed sequences into BTreeSet, and evaluate Ord::cmp across all eight ordered types.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code, BTreeSet reproduces canonical order and deduplicates identical values, and ResolveC12MpCat5DeclarationParams orders strictly by expected_member.
#[test]
fn closed_set_and_ordered_declaration_types_sort_deterministically_in_ascending_order() {
    // Arrange
    let reversed_domains = [
        C12MpCat5DeclarationDomain::InnerFamily,
        C12MpCat5DeclarationDomain::Domain,
        C12MpCat5DeclarationDomain::InnerFamily,
    ];
    let reversed_families = [
        C12MpCat5InnerFamily::Kdf,
        C12MpCat5InnerFamily::Hashing,
        C12MpCat5InnerFamily::Entropy,
        C12MpCat5InnerFamily::Kdf,
    ];
    let params_cat5 =
        build_resolve_c12_mp_cat5_declaration_params(ResolveC12MpCat5DeclarationParamsOverrides {
            expected_member: Some(KemIdentifier::C12MpCat5),
        });
    let params_cat3 =
        build_resolve_c12_mp_cat5_declaration_params(ResolveC12MpCat5DeclarationParamsOverrides {
            expected_member: Some(KemIdentifier::C12MpCat3),
        });
    let params_dual =
        build_resolve_c12_mp_cat5_declaration_params(ResolveC12MpCat5DeclarationParamsOverrides {
            expected_member: Some(KemIdentifier::DualC12Bls12_381),
        });
    let first_selections = build_c12_mp_cat5_inner_selections(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );
    let second_selections = build_c12_mp_cat5_inner_selections(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );
    let first_declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let second_declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let first_deps =
        build_resolve_c12_mp_cat5_declaration_deps(ResolveC12MpCat5DeclarationDepsOverrides {});
    let second_deps =
        build_resolve_c12_mp_cat5_declaration_deps(ResolveC12MpCat5DeclarationDepsOverrides {});
    let first_payload = build_resolve_c12_mp_cat5_declaration_payload(
        ResolveC12MpCat5DeclarationPayloadOverrides::default(),
    );
    let second_payload = build_resolve_c12_mp_cat5_declaration_payload(
        ResolveC12MpCat5DeclarationPayloadOverrides::default(),
    );
    let first_success = build_resolve_c12_mp_cat5_declaration_success_return(
        ResolveC12MpCat5DeclarationSuccessReturnOverrides::default(),
    );
    let second_success = build_resolve_c12_mp_cat5_declaration_success_return(
        ResolveC12MpCat5DeclarationSuccessReturnOverrides::default(),
    );

    // Act
    let sorted_domains: Vec<C12MpCat5DeclarationDomain> =
        BTreeSet::from(reversed_domains).into_iter().collect();
    let sorted_families: Vec<C12MpCat5InnerFamily> =
        BTreeSet::from(reversed_families).into_iter().collect();
    let sorted_params: Vec<_> =
        BTreeSet::from([params_dual, params_cat5, params_cat3, params_dual])
            .into_iter()
            .collect();
    let selections_set = BTreeSet::from([first_selections.clone(), second_selections.clone()]);
    let declaration_set = BTreeSet::from([first_declaration.clone(), second_declaration.clone()]);
    let deps_set = BTreeSet::from([first_deps, second_deps]);
    let payload_set = BTreeSet::from([first_payload, second_payload]);
    let success_set = BTreeSet::from([first_success.clone(), second_success.clone()]);

    // Assert
    for pair in C12MpCat5DeclarationDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in C12MpCat5InnerFamily::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(sorted_domains, C12MpCat5DeclarationDomain::ALL);
    assert_eq!(sorted_families, C12MpCat5InnerFamily::ALL);
    assert_eq!(sorted_params, vec![params_cat5, params_cat3, params_dual]);
    assert_eq!(first_selections.cmp(&second_selections), Ordering::Equal);
    assert_eq!(selections_set.len(), 1);
    assert_eq!(first_declaration.cmp(&second_declaration), Ordering::Equal);
    assert_eq!(declaration_set.len(), 1);
    assert_eq!(first_deps.cmp(&second_deps), Ordering::Equal);
    assert_eq!(deps_set.len(), 1);
    assert_eq!(first_payload.cmp(&second_payload), Ordering::Equal);
    assert_eq!(payload_set.len(), 1);
    assert_eq!(first_success.cmp(&second_success), Ordering::Equal);
    assert_eq!(success_set.len(), 1);
} // closed_set_and_ordered_declaration_types_sort_deterministically_in_ascending_order
