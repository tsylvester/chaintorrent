//! Unit tests for [`super`] closed identifiers, closed-set total ordering, collaborator error source delegation,
//! and pre-effect single-use recovery errors.

#![allow(clippy::expect_used)]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseScope, SingleUseWrapperError,
};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::credential_forms::{CredentialForm, CredentialFormsError};

use crate::discrete_gaussian::{
    DiscreteGaussianError, GaussianWidthConstructorParamsOverrides, build_gaussian_width,
};
use crate::mp12_trapdoor::{Mp12HintColumnKind, Mp12TrapdoorError};
use crate::ntt_ring::LatticeRingError;

use super::{
    C12_MP_FO_SEED_BYTES_1BIT, C12_MP_FO_SEED_BYTES_2BIT, C12MpCapsuleNoiseDistribution,
    C12MpCapsuleNoiseKind, C12MpComponentKind, C12MpKemConformanceCheck, C12MpKemError,
    C12MpPresetProfile, C12MpReissuePurpose, C12MpReissueRecoveryErrorConstructorParamsOverrides,
    C12MpSecurityCategory, C12MpSingleUseCoinErrorConstructorParamsOverrides,
    RecoveredReissueInputsOverrides, build_c12_mp_reissue_recovery_error,
    build_c12_mp_single_use_coin_error, build_recovered_reissue_inputs,
};

thread_local! {
    static SCRUBBED_SECRET_DROPS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn record_scrubbed_secret_drop(remaining_len: usize) {
    if remaining_len == 0 {
        SCRUBBED_SECRET_DROPS.with(|c| c.set(c.get().saturating_add(1)));
    }
}

pub(super) fn scrubbed_secret_drop_count() -> usize {
    SCRUBBED_SECRET_DROPS.with(Cell::get)
}

/// Covers: CD-08, CR-08, E93, E94, BRANCH-CLOSED-IDENTIFIER-METADATA
/// Contract: every closed identifier variant and C12MpCapsuleNoiseDistribution projects its canonical spelling, tag, lattice CredentialForm admission, FO seed width, message bit density, and SingleUseCommitMode.
/// Arrange: ALL slices of C12MpSecurityCategory, C12MpPresetProfile, C12MpCapsuleNoiseKind, C12MpReissuePurpose, and C12MpComponentKind plus both C12MpCapsuleNoiseDistribution arms.
/// Act: query name, tag, admits_credential_form, security_category, hint_kind, default_credential_form, fo_seed_byte_length, message_bits_per_coeff, kind, and commit_mode.
/// Assert: every projection matches its declared canonical literal, nonzero tag 1..=N, scope/category rule, and seed/bit width.
#[test]
fn closed_identifiers_and_noise_distribution_project_canonical_metadata() {
    // Arrange
    let w0 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(2),
        denominator: Some(1),
    });
    let w1 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(4),
        denominator: Some(1),
    });
    let uniform_noise = C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise {
        x0_width: w0,
        x1_width: w1,
    };
    let cbd_noise = C12MpCapsuleNoiseDistribution::Cbd2SecretAndNoise;

    // Act
    let cat_meta = C12MpSecurityCategory::ALL.map(|c| (c.name(), c.tag()));
    let purpose_modes = C12MpReissuePurpose::ALL.map(|p| (p.name(), p.tag(), p.commit_mode()));
    let comp_tags: Vec<u8> = C12MpComponentKind::ALL.iter().map(|k| k.tag()).collect();

    // Assert
    assert_eq!(cat_meta, [("cat3", 1_u8), ("cat5", 2_u8)]);
    assert!(C12MpSecurityCategory::Cat3.admits_credential_form(CredentialForm::C12MpCat3Asset));
    assert!(!C12MpSecurityCategory::Cat3.admits_credential_form(CredentialForm::C12MpCat5Asset));
    assert!(
        !C12MpSecurityCategory::Cat3.admits_credential_form(CredentialForm::BonehBoyenBn254Asset)
    );
    assert!(C12MpSecurityCategory::Cat5.admits_credential_form(CredentialForm::C12MpCat5Asset));
    assert!(
        C12MpSecurityCategory::Cat5
            .admits_credential_form(CredentialForm::AlternativeDDualEntitlement)
    );
    assert!(
        !C12MpSecurityCategory::Cat5
            .admits_credential_form(CredentialForm::BonehBoyenBls12_381Entitlement)
    );
    assert_eq!(
        (
            C12MpPresetProfile::Cat3SubgaussianFo.name(),
            C12MpPresetProfile::Cat3SubgaussianFo.tag(),
            C12MpPresetProfile::Cat3SubgaussianFo.security_category(),
            C12MpPresetProfile::Cat3SubgaussianFo.hint_kind(),
            C12MpPresetProfile::Cat3SubgaussianFo.default_credential_form(),
        ),
        (
            "cat3_subgaussian_fo",
            1_u8,
            C12MpSecurityCategory::Cat3,
            Mp12HintColumnKind::ErasedRzLinearHint,
            CredentialForm::C12MpCat3Asset,
        )
    );
    assert_eq!(
        (
            C12MpPresetProfile::Cat5NttPlantedBezoutZeroError.name(),
            C12MpPresetProfile::Cat5NttPlantedBezoutZeroError.tag(),
            C12MpPresetProfile::Cat5NttPlantedBezoutZeroError.security_category(),
            C12MpPresetProfile::Cat5NttPlantedBezoutZeroError.hint_kind(),
            C12MpPresetProfile::Cat5NttPlantedBezoutZeroError.default_credential_form(),
        ),
        (
            "cat5_ntt_planted_bezout_zero_error",
            6_u8,
            C12MpSecurityCategory::Cat5,
            Mp12HintColumnKind::PlantedBezoutHint,
            CredentialForm::C12MpCat5Asset,
        )
    );
    assert_eq!(
        (
            uniform_noise.kind(),
            uniform_noise.fo_seed_byte_length(),
            uniform_noise.message_bits_per_coeff(),
        ),
        (
            C12MpCapsuleNoiseKind::UniformSecretGaussianNoise,
            C12_MP_FO_SEED_BYTES_1BIT,
            1_u32,
        )
    );
    assert_eq!(
        (
            cbd_noise.kind(),
            cbd_noise.fo_seed_byte_length(),
            cbd_noise.message_bits_per_coeff(),
        ),
        (
            C12MpCapsuleNoiseKind::Cbd2SecretAndNoise,
            C12_MP_FO_SEED_BYTES_2BIT,
            2_u32,
        )
    );
    assert_eq!(
        purpose_modes,
        [
            (
                "transfer_or_resale",
                1_u8,
                SingleUseCommitMode::OutputEmission,
            ),
            (
                "holder_assisted_grant",
                2_u8,
                SingleUseCommitMode::HolderAssistedGrantEmission,
            ),
        ]
    );
    assert_eq!(comp_tags, (1_u8..=11_u8).collect::<Vec<u8>>());
    assert_eq!(C12MpComponentKind::MatrixA.name(), "matrix_a");
    assert_eq!(
        C12MpComponentKind::EncapsulatedKey.name(),
        "encapsulated_key"
    );
} // closed_identifiers_and_noise_distribution_project_canonical_metadata

/// Covers: CR-08, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN, BRANCH-CLOSED-IDENTIFIER-NAME-UNKNOWN
/// Contract: try_from_name and TryFrom<&str> round-trip every canonical spelling across all 5 closed identifiers and fail closed with the typed Unknown*Name error on unrecognized text.
/// Arrange: ALL arrays of C12MpSecurityCategory, C12MpPresetProfile, C12MpCapsuleNoiseKind, C12MpReissuePurpose, and C12MpComponentKind plus unrecognized boundary strings.
/// Act: invoke try_from_name and TryFrom::try_from over every known variant name and one unknown spelling per identifier.
/// Assert: every canonical spelling admits its unique variant, all spellings are distinct, and unknown spellings return the exact Unknown*Name variant.
#[test]
fn closed_identifier_boundary_name_admission_accepts_known_and_rejects_unknown() {
    // Arrange
    let unknown = "unrecognized_c12_mp_identifier";

    // Act
    let cat_names: BTreeSet<&'static str> = C12MpSecurityCategory::ALL
        .into_iter()
        .map(|v| v.name())
        .collect();
    let preset_names: BTreeSet<&'static str> = C12MpPresetProfile::ALL
        .into_iter()
        .map(|v| v.name())
        .collect();
    let noise_names: BTreeSet<&'static str> = C12MpCapsuleNoiseKind::ALL
        .into_iter()
        .map(|v| v.name())
        .collect();
    let purpose_names: BTreeSet<&'static str> = C12MpReissuePurpose::ALL
        .into_iter()
        .map(|v| v.name())
        .collect();
    let comp_names: BTreeSet<&'static str> = C12MpComponentKind::ALL
        .into_iter()
        .map(|v| v.name())
        .collect();
    let cat_unknown = C12MpSecurityCategory::try_from_name(unknown);
    let preset_unknown = C12MpPresetProfile::try_from_name(unknown);
    let noise_unknown = C12MpCapsuleNoiseKind::try_from_name(unknown);
    let purpose_unknown = C12MpReissuePurpose::try_from_name(unknown);
    let comp_unknown = C12MpComponentKind::try_from_name(unknown);

    // Assert
    assert_eq!(cat_names.len(), C12MpSecurityCategory::ALL.len());
    assert_eq!(preset_names.len(), C12MpPresetProfile::ALL.len());
    assert_eq!(noise_names.len(), C12MpCapsuleNoiseKind::ALL.len());
    assert_eq!(purpose_names.len(), C12MpReissuePurpose::ALL.len());
    assert_eq!(comp_names.len(), C12MpComponentKind::ALL.len());
    for variant in C12MpSecurityCategory::ALL {
        assert_eq!(
            C12MpSecurityCategory::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(C12MpSecurityCategory::try_from(variant.name()), Ok(variant));
    }
    for variant in C12MpPresetProfile::ALL {
        assert_eq!(
            C12MpPresetProfile::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(C12MpPresetProfile::try_from(variant.name()), Ok(variant));
    }
    for variant in C12MpCapsuleNoiseKind::ALL {
        assert_eq!(
            C12MpCapsuleNoiseKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(C12MpCapsuleNoiseKind::try_from(variant.name()), Ok(variant));
    }
    for variant in C12MpReissuePurpose::ALL {
        assert_eq!(
            C12MpReissuePurpose::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(C12MpReissuePurpose::try_from(variant.name()), Ok(variant));
    }
    for variant in C12MpComponentKind::ALL {
        assert_eq!(
            C12MpComponentKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(C12MpComponentKind::try_from(variant.name()), Ok(variant));
    }
    assert_eq!(
        cat_unknown,
        Err(C12MpKemError::UnknownSecurityCategoryName {
            unrecognized_name: String::from(unknown),
        })
    );
    assert_eq!(
        preset_unknown,
        Err(C12MpKemError::UnknownPresetProfileName {
            unrecognized_name: String::from(unknown),
        })
    );
    assert_eq!(
        noise_unknown,
        Err(C12MpKemError::UnknownCapsuleNoiseKindName {
            unrecognized_name: String::from(unknown),
        })
    );
    assert_eq!(
        purpose_unknown,
        Err(C12MpKemError::UnknownReissuePurposeName {
            unrecognized_name: String::from(unknown),
        })
    );
    assert_eq!(
        comp_unknown,
        Err(C12MpKemError::UnknownComponentKindName {
            unrecognized_name: String::from(unknown),
        })
    );
} // closed_identifier_boundary_name_admission_accepts_known_and_rejects_unknown

/// Covers: CR-08, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders all 6 parameterless closed sets strictly in ascending ALL and tag order and orders C12MpCapsuleNoiseDistribution by variant then GaussianWidth fields.
/// Arrange: reversed ALL slices for C12MpSecurityCategory, C12MpPresetProfile, C12MpCapsuleNoiseKind, C12MpReissuePurpose, C12MpComponentKind, and C12MpKemConformanceCheck plus parameterized C12MpCapsuleNoiseDistribution instances.
/// Act: collect reversed slices into BTreeSet and compare parameterized noise descriptors.
/// Assert: every BTreeSet reproduces ALL identically with strictly ascending tags, and UniformSecretGaussianNoise orders ahead of Cbd2SecretAndNoise and by (x0_width, x1_width).
#[test]
fn closed_sets_order_strictly_ascending_under_ord_and_btreeset() {
    // Arrange
    let narrow = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(2),
        denominator: Some(1),
    });
    let wide = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(5),
        denominator: Some(1),
    });
    let dist_a = C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise {
        x0_width: narrow,
        x1_width: narrow,
    };
    let dist_b = C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise {
        x0_width: narrow,
        x1_width: wide,
    };
    let dist_x0 = C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise {
        x0_width: wide,
        x1_width: narrow,
    };
    let dist_c = C12MpCapsuleNoiseDistribution::Cbd2SecretAndNoise;

    // Act
    let cat_sorted: Vec<_> = C12MpSecurityCategory::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let preset_sorted: Vec<_> = C12MpPresetProfile::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let noise_sorted: Vec<_> = C12MpCapsuleNoiseKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let purpose_sorted: Vec<_> = C12MpReissuePurpose::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let comp_sorted: Vec<_> = C12MpComponentKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_sorted: Vec<_> = C12MpKemConformanceCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(cat_sorted, C12MpSecurityCategory::ALL);
    assert_eq!(preset_sorted, C12MpPresetProfile::ALL);
    assert_eq!(noise_sorted, C12MpCapsuleNoiseKind::ALL);
    assert_eq!(purpose_sorted, C12MpReissuePurpose::ALL);
    assert_eq!(comp_sorted, C12MpComponentKind::ALL);
    assert_eq!(check_sorted, C12MpKemConformanceCheck::ALL);
    assert!(
        C12MpSecurityCategory::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        C12MpPresetProfile::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        C12MpCapsuleNoiseKind::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        C12MpReissuePurpose::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        C12MpComponentKind::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        C12MpKemConformanceCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(dist_a < dist_b && dist_b < dist_x0 && dist_x0 < dist_c);
} // closed_sets_order_strictly_ascending_under_ord_and_btreeset

/// Covers: CD-08, CR-08, BRANCH-ERRORS-AND-PRE-EFFECT-SINGLE-USE-RECOVERY
/// Contract: C12MpKemError delegates std::error::Error::source across all 7 collaborator variants (None on local variants), and C12MpSingleUseCoinError / C12MpReissueRecoveryError render secret-free diagnostics, expose reason() as source(), and recover unconsumed SingleUseWrapper inputs intact by move.
/// Arrange: all 7 collaborator C12MpKemError variants, one local C12MpKemError, and built C12MpSingleUseCoinError and C12MpReissueRecoveryError instances alongside expected SingleUseWrapper equivalents.
/// Act: inspect Display and source() downcasts on all errors, format recovery errors via Debug/Display, and extract unconsumed wrappers via into_unconsumed_coin and into_unconsumed.
/// Assert: every collaborator source() downcasts to its exact inner error, local source() is None, recovery Debug/Display omit secret bytes, and recovered wrappers match expected single-use forms and contents.
#[test]
fn errors_delegate_collaborator_sources_and_recover_unconsumed_single_use_wrappers() {
    fn assert_collaborator_source<E: Error + PartialEq + std::fmt::Debug + 'static>(
        outer: &C12MpKemError,
        expected: &E,
    ) {
        assert_eq!(
            outer.source().and_then(|s| s.downcast_ref::<E>()),
            Some(expected)
        );
    }

    // Arrange
    let e_ring = C12MpKemError::LatticeRing(LatticeRingError::CompositeModulus { modulus: 9 });
    let e_gauss = C12MpKemError::DiscreteGaussian(DiscreteGaussianError::EmptyDomainTag);
    let e_trap = C12MpKemError::Mp12Trapdoor(Mp12TrapdoorError::EmptyDomainTag);
    let e_cred = C12MpKemError::CredentialForms(CredentialFormsError::EmptyProductEncoding);
    let e_cap = C12MpKemError::CapsuleAndKeyForms(CapsuleAndKeyFormsError::EmptyProductEncoding);
    let e_sec = C12MpKemError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength);
    let su_inner = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let e_su = C12MpKemError::SingleUseWrapper(su_inner);
    let e_local = C12MpKemError::FoCapsuleCheckFailed;

    let expected_coin = super::mock::build_default_secret_coin(0x71);
    let coin_err = build_c12_mp_single_use_coin_error(
        C12MpSingleUseCoinErrorConstructorParamsOverrides::default(),
    );
    let expected_pair = build_recovered_reissue_inputs(RecoveredReissueInputsOverrides::default());
    let reissue_err = build_c12_mp_reissue_recovery_error(
        C12MpReissueRecoveryErrorConstructorParamsOverrides::default(),
    );

    // Act
    let coin_err_text = format!("{coin_err:?} {coin_err}");
    let reissue_err_text = format!("{reissue_err:?} {reissue_err}");
    let coin_src_eq = coin_err
        .source()
        .and_then(|s| s.downcast_ref::<C12MpKemError>())
        == Some(&C12MpKemError::EmptyDomainTag);
    let reissue_src_eq = reissue_err
        .source()
        .and_then(|s| s.downcast_ref::<C12MpKemError>())
        == Some(&C12MpKemError::EmptyDomainTag);
    let recovered_coin = coin_err.into_unconsumed_coin();
    let recovered_pair = reissue_err.into_unconsumed();

    // Assert
    assert_collaborator_source(&e_ring, &LatticeRingError::CompositeModulus { modulus: 9 });
    assert_collaborator_source(&e_gauss, &DiscreteGaussianError::EmptyDomainTag);
    assert_collaborator_source(&e_trap, &Mp12TrapdoorError::EmptyDomainTag);
    assert_collaborator_source(&e_cred, &CredentialFormsError::EmptyProductEncoding);
    assert_collaborator_source(&e_cap, &CapsuleAndKeyFormsError::EmptyProductEncoding);
    assert_collaborator_source(&e_sec, &SecretWrapperError::ZeroDeclaredByteLength);
    assert_collaborator_source(&e_su, &su_inner);
    assert!(e_local.source().is_none());
    assert!(!e_local.to_string().is_empty());
    assert!(coin_src_eq && reissue_src_eq);
    assert!(!coin_err_text.is_empty() && !reissue_err_text.is_empty());
    assert!(
        !coin_err_text.contains("qqqqqqqq")
            && !coin_err_text.contains("113, 113")
            && !coin_err_text.contains("71717171")
    );
    assert!(
        !reissue_err_text.contains("rrrrrrrr")
            && !reissue_err_text.contains("114, 114")
            && !reissue_err_text.contains("72727272")
    );
    assert_eq!(recovered_coin, expected_coin);
    assert_eq!(recovered_pair, expected_pair);
} // errors_delegate_collaborator_sources_and_recover_unconsumed_single_use_wrappers
