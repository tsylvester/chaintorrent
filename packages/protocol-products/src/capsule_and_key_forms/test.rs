//! Unit tests for closed domain and sidecar-wrapping-suite identifiers, closed bounded `*FormDescriptor` spellings, wire codes, boundary admissions/refusals, `SidecarEntryFormDescriptor::resolve`, and `*View` projections.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, IdentityScope};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_parameter_set_digest, build_parameter_set_digest_view,
};
use crate::piece_geometry::CounterLayout;

use super::{
    AES_256_PIECE_GROUP_KEY_BYTES, ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES,
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, BN254_GT_ENCAPSULATED_KEY_BYTES,
    BonehBoyenBls12_381CapsuleMaterialViewOverrides, C12_MP_ENCAPSULATED_KEY_BYTES,
    CapsuleAndKeyFormsDomain, CapsuleAndKeyFormsError, CapsuleFormDescriptor, CapsuleView,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyViewOverrides, PieceGroupKeyFormDescriptor,
    PieceGroupKeyViewOverrides, SidecarEntryFormDescriptor, SidecarEntryViewOverrides,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyViewOverrides, build_boneh_boyen_bls12_381_capsule_material_view,
    build_encapsulated_key_view, build_piece_group_key_view, build_sidecar_entry_view,
    build_wrapped_piece_group_key_view,
};

/// Covers: CR-06, XA-01, BRANCH-DOMAIN-IDENTIFIER-SPELLING, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: CapsuleAndKeyFormsDomain and SidecarWrapSuiteIdentifier expose distinct canonical snake-case spellings and nonzero u8 wire codes across ALL, admit known spellings and wire codes round-trip, and refuse unrecognized spellings and wire codes with UnknownIdentifierName and UnknownWireCode.
/// Arrange: ALL slices of CapsuleAndKeyFormsDomain (7) and SidecarWrapSuiteIdentifier (2), unrecognized spellings ("", "CAPSULE_FORM", "blake3"), and out-of-range wire codes (0, 8, 3, u8::MAX).
/// Act: query name() and wire_code() across ALL, admit each via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and pass unknown spellings and wire codes.
/// Assert: all spellings and wire codes within each identifier set are nonzero and distinct, every known spelling and wire code round-trips to its exact variant, and every unknown spelling or wire code returns the exact UnknownIdentifierName or UnknownWireCode refusal.
#[test]
fn domain_and_wrap_suite_identifiers_round_trip_known_values_and_refuse_unknown_boundary_inputs() {
    // Arrange
    let all_domains = CapsuleAndKeyFormsDomain::ALL;
    let all_suites = SidecarWrapSuiteIdentifier::ALL;
    let bad_domain_names = ["", "DOMAIN", "unknown_capsule_domain"];
    let bad_suite_names = ["", "KMAC256_OPTION_H1", "blake3"];
    let bad_domain_codes = [0_u8, 8_u8, u8::MAX];
    let bad_suite_codes = [0_u8, 3_u8, u8::MAX];

    // Act
    let domain_names: HashSet<&'static str> = all_domains
        .into_iter()
        .map(CapsuleAndKeyFormsDomain::name)
        .collect();
    let domain_codes: HashSet<u8> = all_domains
        .into_iter()
        .map(CapsuleAndKeyFormsDomain::wire_code)
        .collect();
    let suite_names: HashSet<&'static str> = all_suites
        .into_iter()
        .map(SidecarWrapSuiteIdentifier::name)
        .collect();
    let suite_codes: HashSet<u8> = all_suites
        .into_iter()
        .map(SidecarWrapSuiteIdentifier::wire_code)
        .collect();

    // Assert
    assert_eq!(all_domains.len(), 7);
    assert_eq!(domain_names.len(), 7);
    assert_eq!(domain_codes.len(), 7);
    assert!(!domain_codes.contains(&0_u8));
    for variant in all_domains {
        assert_eq!(
            CapsuleAndKeyFormsDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            CapsuleAndKeyFormsDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            CapsuleAndKeyFormsDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            CapsuleAndKeyFormsDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for bad_name in bad_domain_names {
        assert_eq!(
            CapsuleAndKeyFormsDomain::try_from_name(bad_name),
            Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
                domain: CapsuleAndKeyFormsDomain::Domain,
                unrecognized_name: bad_name.to_owned(),
            })
        );
    }
    for bad_code in bad_domain_codes {
        assert_eq!(
            CapsuleAndKeyFormsDomain::try_from_wire_code(bad_code),
            Err(CapsuleAndKeyFormsError::UnknownWireCode {
                domain: CapsuleAndKeyFormsDomain::Domain,
                wire_code: bad_code,
            })
        );
    }

    assert_eq!(all_suites.len(), 2);
    assert_eq!(suite_names.len(), 2);
    assert_eq!(suite_codes.len(), 2);
    assert_eq!(
        SidecarWrapSuiteIdentifier::Kmac256OptionH1.name(),
        "kmac256_option_h1"
    );
    assert_eq!(
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical.name(),
        "blake3_keyed_classical"
    );
    assert_eq!(SidecarWrapSuiteIdentifier::Kmac256OptionH1.wire_code(), 1);
    assert_eq!(
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical.wire_code(),
        2
    );
    for suite in all_suites {
        assert_eq!(
            SidecarWrapSuiteIdentifier::try_from_name(suite.name()),
            Ok(suite)
        );
        assert_eq!(
            SidecarWrapSuiteIdentifier::try_from(suite.name()),
            Ok(suite)
        );
        assert_eq!(
            SidecarWrapSuiteIdentifier::try_from_wire_code(suite.wire_code()),
            Ok(suite)
        );
        assert_eq!(
            SidecarWrapSuiteIdentifier::try_from(suite.wire_code()),
            Ok(suite)
        );
    }
    for bad_name in bad_suite_names {
        assert_eq!(
            SidecarWrapSuiteIdentifier::try_from_name(bad_name),
            Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
                domain: CapsuleAndKeyFormsDomain::SidecarWrapSuite,
                unrecognized_name: bad_name.to_owned(),
            })
        );
    }
    for bad_code in bad_suite_codes {
        assert_eq!(
            SidecarWrapSuiteIdentifier::try_from_wire_code(bad_code),
            Err(CapsuleAndKeyFormsError::UnknownWireCode {
                domain: CapsuleAndKeyFormsDomain::SidecarWrapSuite,
                wire_code: bad_code,
            })
        );
    }
} // domain_and_wrap_suite_identifiers_round_trip_known_values_and_refuse_unknown_boundary_inputs

/// Covers: CR-06, CR-08, BRANCH-WRAP-SUITE-ADMITS-CREDENTIAL-FORM, BRANCH-WRAP-SUITE-REFUSES-LATTICE-UNDER-BLAKE3, BRANCH-SIDECAR-ENTRY-FORM-RESOLVE-ADMITTED, BRANCH-SIDECAR-ENTRY-FORM-RESOLVE-UNSUPPORTED
/// Contract: Kmac256OptionH1 admits all 6 CredentialForm variants, Blake3KeyedClassical admits only the 4 pairing-only BonehBoyen* forms and refuses C12MpAsset and AlternativeDDualEntitlement, and SidecarEntryFormDescriptor::resolve maps the 10 admitted pairs and refuses the 2 lattice-under-BLAKE3 pairs.
/// Arrange: all 6 CredentialForm variants paired with Kmac256OptionH1 and Blake3KeyedClassical.
/// Act: evaluate SidecarWrapSuiteIdentifier::admits_credential_form and SidecarEntryFormDescriptor::resolve across all 12 pairs.
/// Assert: all 6 Kmac256OptionH1 pairs and 4 pairing Blake3KeyedClassical pairs return true and resolve to their unique SidecarEntryFormDescriptor; (C12MpAsset, Blake3KeyedClassical) and (AlternativeDDualEntitlement, Blake3KeyedClassical) return false and Err(UnsupportedCredentialWrapSuiteCombination).
#[test]
fn wrap_suite_admission_and_sidecar_entry_form_resolution_enforce_lattice_post_quantum_gating() {
    // Arrange
    let kmac = SidecarWrapSuiteIdentifier::Kmac256OptionH1;
    let blake3 = SidecarWrapSuiteIdentifier::Blake3KeyedClassical;

    // Act
    let mut resolved_variants = HashSet::new();
    for cf in CredentialForm::ALL {
        if kmac.admits_credential_form(cf)
            && let Ok(desc) = SidecarEntryFormDescriptor::resolve(cf, kmac)
        {
            resolved_variants.insert(desc);
        }
        if blake3.admits_credential_form(cf)
            && let Ok(desc) = SidecarEntryFormDescriptor::resolve(cf, blake3)
        {
            resolved_variants.insert(desc);
        }
    }
    let refused_c12 = SidecarEntryFormDescriptor::resolve(CredentialForm::C12MpAsset, blake3);
    let refused_alt_d =
        SidecarEntryFormDescriptor::resolve(CredentialForm::AlternativeDDualEntitlement, blake3);

    // Assert
    for cf in CredentialForm::ALL {
        assert!(kmac.admits_credential_form(cf));
    }
    assert!(!blake3.admits_credential_form(CredentialForm::C12MpAsset));
    assert!(!blake3.admits_credential_form(CredentialForm::AlternativeDDualEntitlement));
    assert!(blake3.admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset));
    assert!(blake3.admits_credential_form(CredentialForm::BonehBoyenBls12_381Entitlement));
    assert!(blake3.admits_credential_form(CredentialForm::BonehBoyenBn254Asset));
    assert!(blake3.admits_credential_form(CredentialForm::BonehBoyenBn254Entitlement));
    assert_eq!(resolved_variants.len(), 10);
    assert_eq!(
        refused_c12,
        Err(
            CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                credential_form: CredentialForm::C12MpAsset,
                wrap_suite: blake3,
            }
        )
    );
    assert_eq!(
        refused_alt_d,
        Err(
            CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                wrap_suite: blake3,
            }
        )
    );
} // wrap_suite_admission_and_sidecar_entry_form_resolution_enforce_lattice_post_quantum_gating

/// Covers: CR-06, CR-08, XA-01, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN
/// Contract: all five closed *FormDescriptor sets round-trip known spellings and nonzero wire codes, refuse unknown spellings and wire codes under their owning domain, and project exact typed capabilities, scopes, layouts, wrapping suites, key lengths, and view metadata.
/// Arrange: ALL slices of CapsuleFormDescriptor (6), EncapsulatedKeyFormDescriptor (6), PieceGroupKeyFormDescriptor (2), WrappedPieceGroupKeyFormDescriptor (4), and SidecarEntryFormDescriptor (10), plus built CapsuleView, EncapsulatedKeyView, PieceGroupKeyView, WrappedPieceGroupKeyView, and SidecarEntryView with custom ParameterSetDigest.
/// Act: verify name, wire_code, try_from_name/TryFrom<&str>, try_from_wire_code/TryFrom<u8>, unknown refusals, descriptor projections/constructors, and view projections.
/// Assert: all 28 descriptors have distinct spellings and nonzero wire codes within their domains, unknown names/codes return domain-typed UnknownIdentifierName/UnknownWireCode, key_byte_length returns 64/576/384/32, and every view projection matches its underlying identifiers and &ParameterSetDigest.
#[test]
fn form_descriptors_and_typed_views_round_trip_admissions_refuse_unknowns_and_project_exact_metadata()
 {
    // Arrange
    let custom_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xAB_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let capsule_view = CapsuleView::BonehBoyenBls12_381Entitlement(
        build_boneh_boyen_bls12_381_capsule_material_view(
            BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                parameter_set_digest: Some(custom_digest.clone()),
                ..BonehBoyenBls12_381CapsuleMaterialViewOverrides::default()
            },
        ),
    );
    let enc_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
        parameter_set_digest: Some(custom_digest.clone()),
        key_material: None,
    });
    let pgk_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        counter_layout: Some(CounterLayout::AesCtr96Iv32Block),
        ..PieceGroupKeyViewOverrides::default()
    });
    let wrapped_view = build_wrapped_piece_group_key_view(WrappedPieceGroupKeyViewOverrides {
        wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
        counter_layout: Some(CounterLayout::AesCtr96Iv32Block),
        ..WrappedPieceGroupKeyViewOverrides::default()
    });
    let sidecar_view = build_sidecar_entry_view(SidecarEntryViewOverrides {
        wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
        capsule: Some(capsule_view.clone()),
        ..SidecarEntryViewOverrides::default()
    });

    // Act
    let cap_unknown_name = CapsuleFormDescriptor::try_from_name("capsule_unknown");
    let cap_unknown_code = CapsuleFormDescriptor::try_from_wire_code(0);
    let ek_unknown_name = EncapsulatedKeyFormDescriptor::try_from_name("ek_unknown");
    let ek_unknown_code = EncapsulatedKeyFormDescriptor::try_from_wire_code(7);
    let pgk_unknown_name = PieceGroupKeyFormDescriptor::try_from_name("pgk_unknown");
    let pgk_unknown_code = PieceGroupKeyFormDescriptor::try_from_wire_code(3);
    let wpgk_unknown_name = WrappedPieceGroupKeyFormDescriptor::try_from_name("wpgk_unknown");
    let wpgk_unknown_code = WrappedPieceGroupKeyFormDescriptor::try_from_wire_code(5);
    let se_unknown_name = SidecarEntryFormDescriptor::try_from_name("se_unknown");
    let se_unknown_code = SidecarEntryFormDescriptor::try_from_wire_code(11);

    // Assert
    for desc in CapsuleFormDescriptor::ALL {
        assert!(desc.name().starts_with("capsule_"));
        assert_ne!(desc.wire_code(), 0);
        assert_eq!(CapsuleFormDescriptor::try_from(desc.name()), Ok(desc));
        assert_eq!(CapsuleFormDescriptor::try_from(desc.wire_code()), Ok(desc));
        assert_eq!(
            CapsuleFormDescriptor::from_credential_form(desc.credential_form()),
            desc
        );
        assert_eq!(
            desc.capability_choice(),
            desc.credential_form().capability_choice()
        );
        assert_eq!(
            desc.identity_scope(),
            desc.credential_form().identity_scope()
        );
    }
    for desc in EncapsulatedKeyFormDescriptor::ALL {
        assert!(desc.name().starts_with("encapsulated_key_"));
        assert_ne!(desc.wire_code(), 0);
        assert_eq!(
            EncapsulatedKeyFormDescriptor::try_from(desc.name()),
            Ok(desc)
        );
        assert_eq!(
            EncapsulatedKeyFormDescriptor::try_from(desc.wire_code()),
            Ok(desc)
        );
        assert_eq!(
            EncapsulatedKeyFormDescriptor::from_credential_form(desc.credential_form()),
            desc
        );
        assert_eq!(
            desc.capability_choice(),
            desc.credential_form().capability_choice()
        );
        assert_eq!(
            desc.identity_scope(),
            desc.credential_form().identity_scope()
        );
    }
    assert_eq!(
        EncapsulatedKeyFormDescriptor::C12MpAsset.key_byte_length(),
        C12_MP_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset.key_byte_length(),
        BLS12_381_GT_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(
        EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement.key_byte_length(),
        BN254_GT_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(
        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement.key_byte_length(),
        ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES
    );

    for desc in PieceGroupKeyFormDescriptor::ALL {
        assert!(desc.name().starts_with("piece_group_key_"));
        assert_ne!(desc.wire_code(), 0);
        assert_eq!(PieceGroupKeyFormDescriptor::try_from(desc.name()), Ok(desc));
        assert_eq!(
            PieceGroupKeyFormDescriptor::try_from(desc.wire_code()),
            Ok(desc)
        );
        assert_eq!(
            PieceGroupKeyFormDescriptor::from_counter_layout(desc.counter_layout()),
            desc
        );
        assert_eq!(desc.key_byte_length(), AES_256_PIECE_GROUP_KEY_BYTES);
    }
    for desc in WrappedPieceGroupKeyFormDescriptor::ALL {
        assert!(desc.name().starts_with("wrapped_piece_group_key_"));
        assert_ne!(desc.wire_code(), 0);
        assert_eq!(
            WrappedPieceGroupKeyFormDescriptor::try_from(desc.name()),
            Ok(desc)
        );
        assert_eq!(
            WrappedPieceGroupKeyFormDescriptor::try_from(desc.wire_code()),
            Ok(desc)
        );
        assert_eq!(
            WrappedPieceGroupKeyFormDescriptor::resolve(desc.wrap_suite(), desc.counter_layout()),
            desc
        );
    }
    for desc in SidecarEntryFormDescriptor::ALL {
        assert!(desc.name().starts_with("sidecar_entry_"));
        assert_ne!(desc.wire_code(), 0);
        assert_eq!(SidecarEntryFormDescriptor::try_from(desc.name()), Ok(desc));
        assert_eq!(
            SidecarEntryFormDescriptor::try_from(desc.wire_code()),
            Ok(desc)
        );
        assert_eq!(
            SidecarEntryFormDescriptor::resolve(desc.credential_form(), desc.wrap_suite()),
            Ok(desc)
        );
        assert_eq!(
            desc.capsule_form(),
            CapsuleFormDescriptor::from_credential_form(desc.credential_form())
        );
        assert_eq!(
            desc.capability_choice(),
            desc.credential_form().capability_choice()
        );
        assert_eq!(
            desc.identity_scope(),
            desc.credential_form().identity_scope()
        );
    }

    assert_eq!(
        cap_unknown_name,
        Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
            domain: CapsuleAndKeyFormsDomain::CapsuleForm,
            unrecognized_name: "capsule_unknown".to_owned(),
        })
    );
    assert_eq!(
        cap_unknown_code,
        Err(CapsuleAndKeyFormsError::UnknownWireCode {
            domain: CapsuleAndKeyFormsDomain::CapsuleForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        ek_unknown_name,
        Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
            domain: CapsuleAndKeyFormsDomain::EncapsulatedKeyForm,
            unrecognized_name: "ek_unknown".to_owned(),
        })
    );
    assert_eq!(
        ek_unknown_code,
        Err(CapsuleAndKeyFormsError::UnknownWireCode {
            domain: CapsuleAndKeyFormsDomain::EncapsulatedKeyForm,
            wire_code: 7,
        })
    );
    assert_eq!(
        pgk_unknown_name,
        Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
            domain: CapsuleAndKeyFormsDomain::PieceGroupKeyForm,
            unrecognized_name: "pgk_unknown".to_owned(),
        })
    );
    assert_eq!(
        pgk_unknown_code,
        Err(CapsuleAndKeyFormsError::UnknownWireCode {
            domain: CapsuleAndKeyFormsDomain::PieceGroupKeyForm,
            wire_code: 3,
        })
    );
    assert_eq!(
        wpgk_unknown_name,
        Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
            domain: CapsuleAndKeyFormsDomain::WrappedPieceGroupKeyForm,
            unrecognized_name: "wpgk_unknown".to_owned(),
        })
    );
    assert_eq!(
        wpgk_unknown_code,
        Err(CapsuleAndKeyFormsError::UnknownWireCode {
            domain: CapsuleAndKeyFormsDomain::WrappedPieceGroupKeyForm,
            wire_code: 5,
        })
    );
    assert_eq!(
        se_unknown_name,
        Err(CapsuleAndKeyFormsError::UnknownIdentifierName {
            domain: CapsuleAndKeyFormsDomain::SidecarEntryForm,
            unrecognized_name: "se_unknown".to_owned(),
        })
    );
    assert_eq!(
        se_unknown_code,
        Err(CapsuleAndKeyFormsError::UnknownWireCode {
            domain: CapsuleAndKeyFormsDomain::SidecarEntryForm,
            wire_code: 11,
        })
    );

    assert_eq!(
        capsule_view.form_descriptor(),
        CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement
    );
    assert_eq!(
        capsule_view.credential_form(),
        CredentialForm::BonehBoyenBls12_381Entitlement
    );
    assert_eq!(
        capsule_view.capability_choice(),
        AlgebraicCapabilityChoice::Bls12_381
    );
    assert_eq!(
        capsule_view.identity_scope(),
        IdentityScope::EntitlementScope
    );
    assert_eq!(capsule_view.parameter_set_digest(), &custom_digest);

    assert_eq!(
        enc_view.credential_form(),
        CredentialForm::AlternativeDDualEntitlement
    );
    assert_eq!(
        enc_view.capability_choice(),
        AlgebraicCapabilityChoice::DualModuleLweBls12_381
    );
    assert_eq!(enc_view.identity_scope(), IdentityScope::EntitlementScope);

    assert_eq!(
        pgk_view.form_descriptor(),
        PieceGroupKeyFormDescriptor::Aes256Ctr96Iv32Block
    );
    assert_eq!(
        wrapped_view.form_descriptor(),
        WrappedPieceGroupKeyFormDescriptor::Blake3KeyedAes256Ctr96Iv32Block
    );
    assert_eq!(
        sidecar_view.form_descriptor(),
        Ok(SidecarEntryFormDescriptor::BonehBoyenBls12_381EntitlementBlake3Keyed)
    );
    assert_eq!(
        sidecar_view.credential_form(),
        CredentialForm::BonehBoyenBls12_381Entitlement
    );
    assert_eq!(
        sidecar_view.capability_choice(),
        AlgebraicCapabilityChoice::Bls12_381
    );
    assert_eq!(
        sidecar_view.identity_scope(),
        IdentityScope::EntitlementScope
    );
    assert_eq!(sidecar_view.parameter_set_digest(), &custom_digest);
} // form_descriptors_and_typed_views_round_trip_admissions_refuse_unknowns_and_project_exact_metadata
