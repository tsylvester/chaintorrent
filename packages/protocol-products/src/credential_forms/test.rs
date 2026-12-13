//! Unit tests for closed domain, identity-scope, algebraic-capability, credential-form, and witness-origin identifiers (`CD-08`, `CR-08`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use boundary_wrappers::single_use_wrapper::SingleUseScope;

use super::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsDomain, CredentialFormsError,
    IdentityScope, WitnessOrigin,
};

/// Covers: CD-08, CR-08, XA-01, BRANCH-DOMAIN-IDENTIFIER-SPELLING, BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE
/// Contract: every closed variant of CredentialFormsDomain, IdentityScope, AlgebraicCapabilityChoice, CredentialForm, and WitnessOrigin exposes a distinct lowercase snake-case spelling and distinct nonzero contiguous u8 wire code.
/// Arrange: ALL slices of CredentialFormsDomain (9), IdentityScope (2), AlgebraicCapabilityChoice (4), CredentialForm (6), and WitnessOrigin (2).
/// Act: collect name() spellings and wire_code() values across all five closed identifier sets.
/// Assert: each set exposes exact expected snake-case spellings with zero duplicates and contiguous nonzero wire codes 1..=N.
#[test]
fn closed_identifiers_expose_distinct_spellings_and_nonzero_contiguous_wire_codes() {
    // Arrange
    let domains = CredentialFormsDomain::ALL;
    let scopes = IdentityScope::ALL;
    let capabilities = AlgebraicCapabilityChoice::ALL;
    let forms = CredentialForm::ALL;
    let origins = WitnessOrigin::ALL;

    // Act
    let domain_names: Vec<&'static str> = domains
        .into_iter()
        .map(CredentialFormsDomain::name)
        .collect();
    let unique_domain_names: HashSet<&'static str> = domain_names.iter().copied().collect();
    let domain_codes: Vec<u8> = domains
        .into_iter()
        .map(CredentialFormsDomain::wire_code)
        .collect();
    let scope_names: Vec<&'static str> = scopes.into_iter().map(IdentityScope::name).collect();
    let scope_codes: Vec<u8> = scopes.into_iter().map(IdentityScope::wire_code).collect();
    let cap_names: Vec<&'static str> = capabilities
        .into_iter()
        .map(AlgebraicCapabilityChoice::name)
        .collect();
    let cap_codes: Vec<u8> = capabilities
        .into_iter()
        .map(AlgebraicCapabilityChoice::wire_code)
        .collect();
    let form_names: Vec<&'static str> = forms.into_iter().map(CredentialForm::name).collect();
    let form_codes: Vec<u8> = forms.into_iter().map(CredentialForm::wire_code).collect();
    let origin_names: Vec<&'static str> = origins.into_iter().map(WitnessOrigin::name).collect();
    let origin_codes: Vec<u8> = origins.into_iter().map(WitnessOrigin::wire_code).collect();

    // Assert
    assert_eq!(unique_domain_names.len(), 9);
    assert_eq!(
        domain_names,
        vec![
            "domain",
            "identity_scope",
            "algebraic_capability_choice",
            "credential_form",
            "witness_origin",
            "parameter_set_form",
            "issuance_secret_form",
            "credential_product_form",
            "reissue_witness_form",
        ]
    );
    assert_eq!(domain_codes, (1_u8..=9_u8).collect::<Vec<u8>>());
    assert_eq!(scope_names, vec!["asset_scope", "entitlement_scope"]);
    assert_eq!(scope_codes, vec![1_u8, 2_u8]);
    assert_eq!(
        cap_names,
        vec![
            "module_lwe_cat5",
            "bls12_381",
            "bn254",
            "dual_module_lwe_bls12_381",
        ]
    );
    assert_eq!(cap_codes, vec![1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(
        form_names,
        vec![
            "c12_mp_asset",
            "boneh_boyen_bls12_381_asset",
            "boneh_boyen_bls12_381_entitlement",
            "boneh_boyen_bn254_asset",
            "boneh_boyen_bn254_entitlement",
            "alternative_d_dual_entitlement",
        ]
    );
    assert_eq!(form_codes, (1_u8..=6_u8).collect::<Vec<u8>>());
    assert_eq!(origin_names, vec!["mint_issuance", "transfer_reissue"]);
    assert_eq!(origin_codes, vec![1_u8, 2_u8]);
} // closed_identifiers_expose_distinct_spellings_and_nonzero_contiguous_wire_codes

/// Covers: CD-08, CR-08, XA-01, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name (TryFrom<&str>) and try_from_wire_code (TryFrom<u8>) admit all declared variants and refuse unknown spellings and zero/out-of-range wire codes with domain-tagged errors.
/// Arrange: ALL variants across all five closed identifiers alongside unknown boundary strings and invalid wire codes (0 and out-of-range).
/// Act: round-trip every valid variant through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and pass invalid names and wire codes to each identifier.
/// Assert: every valid variant returns Ok(variant) and every invalid spelling or wire code returns exact Err(UnknownIdentifierName) or Err(UnknownWireCode).
#[test]
fn closed_identifiers_admit_known_and_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_domain = "PARAMETER_SET_FORM";
    let bad_scope = "unscoped";
    let bad_cap = "secp256k1";
    let bad_form = "c12_mp_entitlement";
    let bad_origin = "burn";

    // Act
    let domain_name_err = CredentialFormsDomain::try_from_name(bad_domain);
    let scope_name_err = IdentityScope::try_from(bad_scope);
    let cap_name_err = AlgebraicCapabilityChoice::try_from_name(bad_cap);
    let form_name_err = CredentialForm::try_from(bad_form);
    let origin_name_err = WitnessOrigin::try_from_name(bad_origin);

    let domain_code_err = CredentialFormsDomain::try_from_wire_code(0);
    let scope_code_err = IdentityScope::try_from(3_u8);
    let cap_code_err = AlgebraicCapabilityChoice::try_from_wire_code(5);
    let form_code_err = CredentialForm::try_from(0_u8);
    let origin_code_err = WitnessOrigin::try_from_wire_code(u8::MAX);

    // Assert
    for v in CredentialFormsDomain::ALL {
        assert_eq!(CredentialFormsDomain::try_from_name(v.name()), Ok(v));
        assert_eq!(CredentialFormsDomain::try_from(v.name()), Ok(v));
        assert_eq!(
            CredentialFormsDomain::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(CredentialFormsDomain::try_from(v.wire_code()), Ok(v));
    }
    for v in IdentityScope::ALL {
        assert_eq!(IdentityScope::try_from_name(v.name()), Ok(v));
        assert_eq!(IdentityScope::try_from(v.name()), Ok(v));
        assert_eq!(IdentityScope::try_from_wire_code(v.wire_code()), Ok(v));
        assert_eq!(IdentityScope::try_from(v.wire_code()), Ok(v));
    }
    for v in AlgebraicCapabilityChoice::ALL {
        assert_eq!(AlgebraicCapabilityChoice::try_from_name(v.name()), Ok(v));
        assert_eq!(AlgebraicCapabilityChoice::try_from(v.name()), Ok(v));
        assert_eq!(
            AlgebraicCapabilityChoice::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(AlgebraicCapabilityChoice::try_from(v.wire_code()), Ok(v));
    }
    for v in CredentialForm::ALL {
        assert_eq!(CredentialForm::try_from_name(v.name()), Ok(v));
        assert_eq!(CredentialForm::try_from(v.name()), Ok(v));
        assert_eq!(CredentialForm::try_from_wire_code(v.wire_code()), Ok(v));
        assert_eq!(CredentialForm::try_from(v.wire_code()), Ok(v));
    }
    for v in WitnessOrigin::ALL {
        assert_eq!(WitnessOrigin::try_from_name(v.name()), Ok(v));
        assert_eq!(WitnessOrigin::try_from(v.name()), Ok(v));
        assert_eq!(WitnessOrigin::try_from_wire_code(v.wire_code()), Ok(v));
        assert_eq!(WitnessOrigin::try_from(v.wire_code()), Ok(v));
    }

    assert_eq!(
        domain_name_err,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::Domain,
            unrecognized_name: "PARAMETER_SET_FORM".to_owned(),
        })
    );
    assert_eq!(
        scope_name_err,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::IdentityScope,
            unrecognized_name: "unscoped".to_owned(),
        })
    );
    assert_eq!(
        cap_name_err,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::AlgebraicCapabilityChoice,
            unrecognized_name: "secp256k1".to_owned(),
        })
    );
    assert_eq!(
        form_name_err,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::CredentialForm,
            unrecognized_name: "c12_mp_entitlement".to_owned(),
        })
    );
    assert_eq!(
        origin_name_err,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::WitnessOrigin,
            unrecognized_name: "burn".to_owned(),
        })
    );
    assert_eq!(
        domain_code_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        scope_code_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::IdentityScope,
            wire_code: 3,
        })
    );
    assert_eq!(
        cap_code_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::AlgebraicCapabilityChoice,
            wire_code: 5,
        })
    );
    assert_eq!(
        form_code_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::CredentialForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        origin_code_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::WitnessOrigin,
            wire_code: u8::MAX,
        })
    );
} // closed_identifiers_admit_known_and_refuse_unknown_names_and_wire_codes

/// Covers: CD-08, BRANCH-IDENTITY-SCOPE-ADMITS-HOLDER-GRANT-ASSET, BRANCH-IDENTITY-SCOPE-REFUSES-HOLDER-GRANT-ENTITLEMENT, BRANCH-IDENTITY-SCOPE-TO-SINGLE-USE-SCOPE, BRANCH-IDENTITY-SCOPE-FROM-SINGLE-USE-ADMITTED, BRANCH-IDENTITY-SCOPE-FROM-SINGLE-USE-UNSCOPED-REFUSAL
/// Contract: IdentityScope admits holder-assisted grants only for AssetScope, projects onto scoped SingleUseScope values, and refuses SingleUseScope::Unscoped.
/// Arrange: IdentityScope::AssetScope, IdentityScope::EntitlementScope, and all three SingleUseScope variants.
/// Act: invoke admits_holder_assisted_grant, to_single_use_scope, and try_from_single_use_scope across all variants.
/// Assert: AssetScope admits grant and maps to/from SingleUseScope::AssetScope, EntitlementScope refuses grant and maps to/from SingleUseScope::EntitlementScope, and SingleUseScope::Unscoped returns Err(UnscopedSingleUseScopeNotAdmitted).
#[test]
fn identity_scope_gates_holder_assisted_grants_and_projects_single_use_scopes() {
    // Arrange
    let asset = IdentityScope::AssetScope;
    let entitlement = IdentityScope::EntitlementScope;

    // Act
    let asset_grant = asset.admits_holder_assisted_grant();
    let entitlement_grant = entitlement.admits_holder_assisted_grant();
    let asset_su = asset.to_single_use_scope();
    let entitlement_su = entitlement.to_single_use_scope();
    let from_asset = IdentityScope::try_from_single_use_scope(SingleUseScope::AssetScope);
    let from_entitlement =
        IdentityScope::try_from_single_use_scope(SingleUseScope::EntitlementScope);
    let from_unscoped = IdentityScope::try_from_single_use_scope(SingleUseScope::Unscoped);

    // Assert
    assert!(asset_grant);
    assert!(!entitlement_grant);
    assert_eq!(asset_su, SingleUseScope::AssetScope);
    assert_eq!(entitlement_su, SingleUseScope::EntitlementScope);
    assert_eq!(from_asset, Ok(IdentityScope::AssetScope));
    assert_eq!(from_entitlement, Ok(IdentityScope::EntitlementScope));
    assert_eq!(
        from_unscoped,
        Err(CredentialFormsError::UnscopedSingleUseScopeNotAdmitted)
    );
} // identity_scope_gates_holder_assisted_grants_and_projects_single_use_scopes

/// Covers: CD-08, CR-08, BRANCH-CAPABILITY-CHOICE-USES-LATTICE-ALGEBRA, BRANCH-CAPABILITY-CHOICE-USES-PAIRING-ALGEBRA, BRANCH-CREDENTIAL-FORM-PROJECTIONS, BRANCH-CREDENTIAL-FORM-RESOLVE-ADMITTED, BRANCH-CREDENTIAL-FORM-RESOLVE-UNSUPPORTED-COMBINATION
/// Contract: AlgebraicCapabilityChoice classifies lattice and pairing usage across all four choices, and CredentialForm projects capability_choice/identity_scope/admits_holder_assisted_grant while resolving the six valid pairs and refusing (ModuleLweCat5, EntitlementScope) and (DualModuleLweBls12_381, AssetScope).
/// Arrange: all four AlgebraicCapabilityChoice variants and all eight (AlgebraicCapabilityChoice, IdentityScope) pairs.
/// Act: evaluate uses_lattice_algebra and uses_pairing_algebra on all capability choices, projections on all CredentialForm::ALL variants, and CredentialForm::resolve on all eight pairs.
/// Assert: lattice/pairing classifications match each capability choice, the six admitted pairs resolve to their unique CredentialForm with consistent projections, and the two unsupported pairs return Err(UnsupportedCapabilityScopeCombination).
#[test]
fn capability_choices_and_credential_forms_classify_algebra_and_resolve_scope_combinations() {
    // Arrange
    let mlwe = AlgebraicCapabilityChoice::ModuleLweCat5;
    let bls = AlgebraicCapabilityChoice::Bls12_381;
    let bn = AlgebraicCapabilityChoice::Bn254;
    let dual = AlgebraicCapabilityChoice::DualModuleLweBls12_381;

    // Act
    let r_c12 = CredentialForm::resolve(mlwe, IdentityScope::AssetScope);
    let r_mlwe_ent = CredentialForm::resolve(mlwe, IdentityScope::EntitlementScope);
    let r_bls_asset = CredentialForm::resolve(bls, IdentityScope::AssetScope);
    let r_bls_ent = CredentialForm::resolve(bls, IdentityScope::EntitlementScope);
    let r_bn_asset = CredentialForm::resolve(bn, IdentityScope::AssetScope);
    let r_bn_ent = CredentialForm::resolve(bn, IdentityScope::EntitlementScope);
    let r_dual_asset = CredentialForm::resolve(dual, IdentityScope::AssetScope);
    let r_dual_ent = CredentialForm::resolve(dual, IdentityScope::EntitlementScope);

    // Assert
    assert!(mlwe.uses_lattice_algebra());
    assert!(!mlwe.uses_pairing_algebra());
    assert!(!bls.uses_lattice_algebra());
    assert!(bls.uses_pairing_algebra());
    assert!(!bn.uses_lattice_algebra());
    assert!(bn.uses_pairing_algebra());
    assert!(dual.uses_lattice_algebra());
    assert!(dual.uses_pairing_algebra());

    assert_eq!(r_c12, Ok(CredentialForm::C12MpAsset));
    assert_eq!(r_bls_asset, Ok(CredentialForm::BonehBoyenBls12_381Asset));
    assert_eq!(
        r_bls_ent,
        Ok(CredentialForm::BonehBoyenBls12_381Entitlement)
    );
    assert_eq!(r_bn_asset, Ok(CredentialForm::BonehBoyenBn254Asset));
    assert_eq!(r_bn_ent, Ok(CredentialForm::BonehBoyenBn254Entitlement));
    assert_eq!(r_dual_ent, Ok(CredentialForm::AlternativeDDualEntitlement));

    for form in CredentialForm::ALL {
        assert_eq!(
            CredentialForm::resolve(form.capability_choice(), form.identity_scope()),
            Ok(form)
        );
        assert_eq!(
            form.admits_holder_assisted_grant(),
            form.identity_scope().admits_holder_assisted_grant()
        );
    }

    assert_eq!(
        r_mlwe_ent,
        Err(
            CredentialFormsError::UnsupportedCapabilityScopeCombination {
                capability_choice: mlwe,
                identity_scope: IdentityScope::EntitlementScope,
            }
        )
    );
    assert_eq!(
        r_dual_asset,
        Err(
            CredentialFormsError::UnsupportedCapabilityScopeCombination {
                capability_choice: dual,
                identity_scope: IdentityScope::AssetScope,
            }
        )
    );
} // capability_choices_and_credential_forms_classify_algebra_and_resolve_scope_combinations
