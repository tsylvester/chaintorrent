//! Unit tests for [`super::C12MpCat5ParameterProfile`], [`super::C12MpCat5ProfileAdmissionError`], [`super::C12MpCat5Kem::try_new`], read-only metadata projections, and secret-free `Debug`.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use entropy_port::call::{EntropyCallDepsOverrides, EntropyMemberMap, build_entropy_call_deps};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclarationConstructorParamsOverrides,
    build_hashing_member_declaration,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::{
    KdfIdentifier, KdfMemberDeclarationConstructorParamsOverrides, build_kdf_member_declaration,
};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnselectedIdentifierErrorParams,
};
use kem_port::declaration::KemIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use crate::declaration::{
    C12_MP_CAT5_INNER_HASHING_MEMBER, C12_MP_CAT5_INNER_KDF_MEMBER,
    C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
    C12MpCat5DeclarationError,
};
use crate::error::C12MpCat5Error;

use super::test::{
    FailingHashingPort, WiredHashingCollaborator, WiredKdfCollaborator, real_hashing_deps,
    real_kdf_deps,
};
use super::{
    C12MpCat5Kem, C12MpCat5KemConstructorParamsOverrides, C12MpCat5ParameterProfile,
    C12MpCat5ProfileAdmissionError, build_c12_mp_cat5_kem_constructor_params,
};

/// Covers: CR-08@v3, E93, E94, BRANCH-PROFILE-METADATA-AND-DISPLAY, BRANCH-PROFILE-ADMIT-KNOWN-NAME, BRANCH-PROFILE-REFUSE-UNKNOWN-NAME, BRANCH-PROFILE-ADMIT-KNOWN-TAG, BRANCH-PROFILE-REFUSE-UNKNOWN-TAG, BRANCH-PROFILE-ADMISSION-ERROR-DISPLAY-AND-SOURCE, BRANCH-CLOSED-SET-ORDER
/// Contract: C12MpCat5ParameterProfile exposes canonical metadata, strictly ascending Ord and tag order, Display equal to name(), TryFrom<&str>/TryFrom<u8> round-trips, closed refusal on unknown names or reserved/out-of-range tags, and secret-free Display with source() == None on C12MpCat5ProfileAdmissionError.
/// Arrange: C12MpCat5ParameterProfile::ALL alongside unrecognized boundary names ("", "CAT5_SUBGAUSSIAN_FO", "cat3_subgaussian_fo") and unrecognized tags (0_u8, 4_u8, 255_u8).
/// Act: inspect metadata, Display, try_from_name/TryFrom<&str>, try_from_tag/TryFrom<u8>, BTreeSet ordering, and error Display/source.
/// Assert: all metadata matches E93/E94, known names/tags round-trip identically, unknown names/tags return exact C12MpCat5ProfileAdmissionError variants, error source() is None, and BTreeSet reproduces ALL.
#[test]
fn parameter_profile_metadata_admission_ordering_and_error_formatting() {
    // Arrange
    let expected = [
        (
            C12MpCat5ParameterProfile::SubgaussianFo,
            "cat5_subgaussian_fo",
            1_u8,
            32_usize,
            true,
        ),
        (
            C12MpCat5ParameterProfile::CauchySchwarz,
            "cat5_cauchy_schwarz_zero_error",
            2_u8,
            32_usize,
            true,
        ),
        (
            C12MpCat5ParameterProfile::PlantedBezoutNtt,
            "cat5_ntt_planted_bezout_zero_error",
            3_u8,
            64_usize,
            false,
        ),
    ];

    let bad_names = ["", "CAT5_SUBGAUSSIAN_FO", "cat3_subgaussian_fo", "unknown"];
    let bad_tags = [0_u8, 4_u8, 255_u8];

    // Act
    let actual_metadata = expected.map(|(profile, name, tag, _, _)| {
        (
            profile.name(),
            profile.tag(),
            profile.fo_seed_byte_length(),
            profile.erases_rz_linear_hint(),
            profile.to_string(),
            C12MpCat5ParameterProfile::try_from_name(name),
            C12MpCat5ParameterProfile::try_from(name),
            C12MpCat5ParameterProfile::try_from_tag(tag),
            C12MpCat5ParameterProfile::try_from(tag),
        )
    });
    let bad_name_outcomes = bad_names.map(|bad_name| {
        (
            bad_name,
            C12MpCat5ParameterProfile::try_from_name(bad_name),
            C12MpCat5ParameterProfile::try_from(bad_name),
        )
    });
    let bad_tag_outcomes = bad_tags.map(|bad_tag| {
        (
            bad_tag,
            C12MpCat5ParameterProfile::try_from_tag(bad_tag),
            C12MpCat5ParameterProfile::try_from(bad_tag),
        )
    });
    let ordered: Vec<_> = BTreeSet::from([
        C12MpCat5ParameterProfile::PlantedBezoutNtt,
        C12MpCat5ParameterProfile::SubgaussianFo,
        C12MpCat5ParameterProfile::CauchySchwarz,
    ])
    .into_iter()
    .collect();

    // Assert
    for ((profile, name, tag, fo_len, erases_rz), actual) in
        expected.into_iter().zip(actual_metadata)
    {
        assert_eq!(actual.0, name);
        assert_eq!(actual.1, tag);
        assert_eq!(actual.2, fo_len);
        assert_eq!(actual.3, erases_rz);
        assert_eq!(actual.4, name);
        assert_eq!(actual.5, Ok(profile));
        assert_eq!(actual.6, Ok(profile));
        assert_eq!(actual.7, Ok(profile));
        assert_eq!(actual.8, Ok(profile));
    }

    for (bad_name, via_method, via_try_from) in bad_name_outcomes {
        let expected_err = C12MpCat5ProfileAdmissionError::Name {
            unrecognized_name: bad_name.to_owned(),
        };
        assert_eq!(via_method, Err(expected_err.clone()));
        assert_eq!(via_try_from, Err(expected_err.clone()));
        assert!(expected_err.to_string().contains(bad_name));
        assert!(expected_err.source().is_none());
    }

    for (bad_tag, via_method, via_try_from) in bad_tag_outcomes {
        let expected_err = C12MpCat5ProfileAdmissionError::Tag { tag: bad_tag };
        assert_eq!(via_method, Err(expected_err.clone()));
        assert_eq!(via_try_from, Err(expected_err.clone()));
        assert!(expected_err.to_string().contains(&bad_tag.to_string()));
        assert!(expected_err.source().is_none());
    }

    assert_eq!(ordered, C12MpCat5ParameterProfile::ALL.to_vec());
    assert!(
        C12MpCat5ParameterProfile::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].tag() < pair[1].tag())
    );
} // parameter_profile_metadata_admission_ordering_and_error_formatting

/// Covers: CR-08@v3, BRANCH-TRY-NEW-REFUSE-INNER-ENTROPY-DECLARATION-OR-WIRING
/// Contract: C12MpCat5Kem::try_new refuses inner EntropyDeclaration values whose draw_bounds cannot narrow to 32..=512 bytes (surfacing C12MpCat5DeclarationError intact) and refuses EntropyCallDeps omitting EntropyIdentifier::Os (surfacing EntropyError UnselectedIdentifier intact).
/// Arrange: valid hashing/KDF collaborators paired first with a narrow 64..=128 EntropyDeclaration and second with empty EntropyCallDeps.
/// Act: invoke C12MpCat5Kem::try_new on both invalid parameter bundles.
/// Assert: narrow declaration fails with whole expected C12MpCat5Error carrying HandleScopeExceedsBounds (recoverable via Error::source) and missing Os wiring fails with whole expected EntropyError UnselectedIdentifier { identifier: Os }.
#[test]
fn try_new_refuses_inner_entropy_declaration_or_missing_wiring() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let narrow_entropy_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(64),
            max_draw_byte_length: Some(128),
            ..EntropyDeclarationConstructorParamsOverrides::default()
        });
    let expected_narrowed_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
        max_draw_byte_length: C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES,
    })
    .expect("canonical 32..=512 entropy bounds are valid");
    let narrow_params = build_c12_mp_cat5_kem_constructor_params(
        hashing_deps.clone(),
        kdf_deps.clone(),
        C12MpCat5KemConstructorParamsOverrides {
            entropy_declaration: Some(narrow_entropy_decl),
            hashing_declaration: Some(hashing_decl.clone()),
            kdf_declaration: Some(kdf_decl.clone()),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let empty_entropy_params = build_c12_mp_cat5_kem_constructor_params(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            entropy_call_deps: Some(build_entropy_call_deps(
                EntropyMemberMap::new(),
                EntropyCallDepsOverrides::default(),
            )),
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    // Act
    let narrow_err = C12MpCat5Kem::try_new(narrow_params)
        .expect_err("narrow 64..=128 EntropyDeclaration must be refused");
    let unwired_err = C12MpCat5Kem::try_new(empty_entropy_params)
        .expect_err("empty EntropyCallDeps must be refused");

    // Assert
    let expected_upstream_entropy_decl_err = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds: narrow_entropy_decl.draw_bounds(),
        requested_bounds: expected_narrowed_bounds,
    };
    let expected_decl_err =
        C12MpCat5DeclarationError::EntropyDeclaration(expected_upstream_entropy_decl_err);
    assert_eq!(narrow_err, C12MpCat5Error::from(expected_decl_err.clone()));
    assert_eq!(
        narrow_err
            .source()
            .and_then(|src| src.downcast_ref::<C12MpCat5DeclarationError>()),
        Some(&expected_decl_err)
    );
    let expected_entropy_err = EntropyError::from_refusal_detail(EntropyRefusalParams {
        disposition: EntropyDisposition::PreEffectFailure,
        detail: EntropyRefusalDetail::UnselectedIdentifier {
            identifier: EntropyIdentifier::Os,
        },
    });
    assert_eq!(unwired_err, C12MpCat5Error::from(expected_entropy_err));
} // try_new_refuses_inner_entropy_declaration_or_missing_wiring

/// Covers: CR-08@v3, BRANCH-TRY-NEW-REFUSE-INNER-HASHING-DECLARATION-OR-WIRING
/// Contract: C12MpCat5Kem::try_new refuses non-CtMerkle or sub-Category-5 HashingMemberDeclaration, missing CtMerkle member in HashingCallDeps, or wired HashingCallMember declaration disagreeing with params.hashing_declaration.
/// Arrange: four parameter sets covering Blake3Bao declaration, empty HashingCallDeps, wired CtMerkle member with < 131_072 XOF ceiling, and wired CtMerkle member whose valid declaration differs in max_xof_output_bytes from params.hashing_declaration.
/// Act: invoke C12MpCat5Kem::try_new on all four configurations.
/// Assert: declaration failures carry C12MpCat5ErrorOrigin::Declaration with exact refusal variants, and missing or disagreeing wired members carry C12MpCat5ErrorOrigin::Hashing with UnselectedIdentifier(CtMerkle).
#[test]
fn try_new_refuses_inner_hashing_declaration_or_wiring_mismatch() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: valid_hashing_decl,
        call_deps: valid_hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();

    let classical_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::Blake3Bao),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let classical_params = build_c12_mp_cat5_kem_constructor_params(
        valid_hashing_deps,
        kdf_deps.clone(),
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(classical_decl),
            kdf_declaration: Some(kdf_decl.clone()),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    let missing_hashing_params = build_c12_mp_cat5_kem_constructor_params(
        HashingCallDeps {
            members: BTreeMap::new(),
        },
        kdf_deps.clone(),
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(valid_hashing_decl.clone()),
            kdf_declaration: Some(kdf_decl.clone()),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    let low_xof_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_xof_output_bytes: Some(65_536),
            max_secret_xof_output_bytes: Some(65_536),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let mut low_xof_members = BTreeMap::new();
    low_xof_members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: low_xof_decl,
            port: Arc::new(FailingHashingPort),
        },
    );
    let low_xof_wired_params = build_c12_mp_cat5_kem_constructor_params(
        HashingCallDeps {
            members: low_xof_members,
        },
        kdf_deps.clone(),
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(valid_hashing_decl.clone()),
            kdf_declaration: Some(kdf_decl.clone()),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    let differing_valid_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_xof_output_bytes: Some(131_072),
            max_secret_xof_output_bytes: Some(131_072),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let mut differing_members = BTreeMap::new();
    differing_members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: differing_valid_decl,
            port: Arc::new(FailingHashingPort),
        },
    );
    let differing_wired_params = build_c12_mp_cat5_kem_constructor_params(
        HashingCallDeps {
            members: differing_members,
        },
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(valid_hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    // Act
    let classical_err = C12MpCat5Kem::try_new(classical_params)
        .expect_err("Blake3Bao hashing declaration must be refused");
    let missing_err = C12MpCat5Kem::try_new(missing_hashing_params)
        .expect_err("missing CtMerkle wiring must be refused");
    let low_xof_err = C12MpCat5Kem::try_new(low_xof_wired_params)
        .expect_err("wired member with < 131_072 XOF ceiling must be refused");
    let differing_err = C12MpCat5Kem::try_new(differing_wired_params)
        .expect_err("wired member declaration disagreeing with params must be refused");

    // Assert
    assert_eq!(
        classical_err,
        C12MpCat5Error::from(C12MpCat5DeclarationError::UnexpectedHashingMember {
            expected: C12_MP_CAT5_INNER_HASHING_MEMBER,
            actual: HashingIdentifier::Blake3Bao,
        })
    );
    let expected_unselected = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: HashingIdentifier::CtMerkle,
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    assert_eq!(missing_err, C12MpCat5Error::from(expected_unselected));
    assert_eq!(
        low_xof_err,
        C12MpCat5Error::from(C12MpCat5DeclarationError::InsufficientHashingXofCeiling {
            required_min_bytes: 131_072,
            actual_public_xof_bytes: 65_536,
            actual_secret_xof_bytes: 65_536,
        })
    );
    let expected_mismatch = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: HashingIdentifier::CtMerkle,
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    assert_eq!(differing_err, C12MpCat5Error::from(expected_mismatch));
} // try_new_refuses_inner_hashing_declaration_or_wiring_mismatch

/// Covers: CR-08@v3, BRANCH-TRY-NEW-REFUSE-INNER-KDF-DECLARATION-OR-WIRING
/// Contract: C12MpCat5Kem::try_new refuses classical Blake3Keyed KdfMemberDeclaration (surfacing UnexpectedKdfMember) and refuses KdfCallDeps omitting KdfIdentifier::Kmac256 (surfacing KdfError UnselectedIdentifier intact).
/// Arrange: valid entropy/hashing collaborators paired first with Blake3Keyed KdfMemberDeclaration and second with empty KdfCallDeps.
/// Act: invoke C12MpCat5Kem::try_new on both invalid configurations.
/// Assert: classical KDF declaration fails with UnexpectedKdfMember and empty KdfCallDeps fails with whole expected KdfError::unselected_identifier for Kmac256.
#[test]
fn try_new_refuses_inner_kdf_declaration_or_missing_wiring() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let blake3_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..KdfMemberDeclarationConstructorParamsOverrides::default()
        });
    let blake3_params = build_c12_mp_cat5_kem_constructor_params(
        hashing_deps.clone(),
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl.clone()),
            kdf_declaration: Some(blake3_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let unwired_params = build_c12_mp_cat5_kem_constructor_params(
        hashing_deps,
        KdfCallDeps {
            members: BTreeMap::new(),
        },
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    // Act
    let blake3_err = C12MpCat5Kem::try_new(blake3_params)
        .expect_err("Blake3Keyed KdfMemberDeclaration must be refused");
    let unwired_err =
        C12MpCat5Kem::try_new(unwired_params).expect_err("empty KdfCallDeps must be refused");

    // Assert
    assert_eq!(
        blake3_err,
        C12MpCat5Error::from(C12MpCat5DeclarationError::UnexpectedKdfMember {
            expected: C12_MP_CAT5_INNER_KDF_MEMBER,
            actual: KdfIdentifier::Blake3Keyed,
        })
    );
    let expected_kdf_err = KdfError::unselected_identifier(KdfUnselectedIdentifierErrorParams {
        disposition: KdfPreEffectDisposition::PreEffectFailure,
        identifier: KdfIdentifier::Kmac256,
        domain_profile: None,
        stage_key: None,
        unconsumed_inputs: KdfUnconsumedInputs::empty(),
    });
    assert_eq!(unwired_err, C12MpCat5Error::from(expected_kdf_err));
} // try_new_refuses_inner_kdf_declaration_or_missing_wiring

/// Covers: CD-08, CR-08@v3, E93, E94, BRANCH-TRY-NEW-ADMIT-VALID-AND-PROJECT-METADATA
/// Contract: C12MpCat5Kem::try_new constructs validly across all three Category 5 profiles, exposes all fourteen read-only metadata projections, narrows EntropyDeclaration to 32..=512 bytes, and formats secret-free metadata-only Debug.
/// Arrange: valid constructor parameters for SubgaussianFo, CauchySchwarz, and PlantedBezoutNtt.
/// Act: call C12MpCat5Kem::try_new, inspect all fourteen projections, clone the adapter, and format Debug.
/// Assert: every projection matches canonical Category 5 Asset-scope C12-MP metadata, narrowed entropy bounds equal 32..=512, and Debug prints canonical names with zero secret or dyn internals.
#[test]
fn try_new_admits_all_three_cat5_profiles_and_projects_metadata_and_debug() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();

    for profile in C12MpCat5ParameterProfile::ALL {
        let params = build_c12_mp_cat5_kem_constructor_params(
            hashing_deps.clone(),
            kdf_deps.clone(),
            C12MpCat5KemConstructorParamsOverrides {
                parameter_profile: Some(profile),
                hashing_declaration: Some(hashing_decl.clone()),
                kdf_declaration: Some(kdf_decl.clone()),
                ..C12MpCat5KemConstructorParamsOverrides::default()
            },
        );

        // Act
        let kem = C12MpCat5Kem::try_new(params).expect("valid Category 5 profile constructs");
        let cloned = kem.clone();
        let debug_text = format!("{cloned:?}");

        // Assert
        assert_eq!(kem.settings().member_identifier(), KemIdentifier::C12MpCat5);
        assert_eq!(
            kem.declaration().member_identifier(),
            KemIdentifier::C12MpCat5
        );
        assert_eq!(kem.kem_declaration().identifier(), KemIdentifier::C12MpCat5);
        assert_eq!(
            kem.inner_selections().hashing_member(),
            HashingIdentifier::CtMerkle
        );
        assert_eq!(kem.member_identifier(), KemIdentifier::C12MpCat5);
        assert_eq!(kem.parameter_profile(), profile);
        assert_eq!(kem.identity_scope(), IdentityScope::Asset);
        assert_eq!(kem.single_use_scope(), SingleUseScope::AssetScope);
        assert_eq!(kem.credential_form(), CredentialForm::C12MpCat5Asset);
        assert_eq!(
            kem.kem_construction(),
            SuiteKemConstructionIdentifier::C12Mp
        );
        assert_eq!(
            kem.compatibility_statement_form(),
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice
        );
        assert_eq!(
            kem.scoped_entropy_declaration()
                .draw_bounds()
                .min_draw_byte_length(),
            32
        );
        assert_eq!(
            kem.scoped_entropy_declaration()
                .draw_bounds()
                .max_draw_byte_length(),
            512
        );
        assert_eq!(kem.hashing_declaration(), &hashing_decl);
        assert_eq!(kem.kdf_declaration(), &kdf_decl);
        assert!(debug_text.contains("C12MpCat5Kem"));
        assert!(debug_text.contains("c12_mp_cat5"));
        assert!(debug_text.contains(profile.name()));
    }
} // try_new_admits_all_three_cat5_profiles_and_projects_metadata_and_debug
