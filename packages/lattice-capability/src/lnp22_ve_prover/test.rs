//! Unit tests proving closed-identifier metadata, boundary spelling admission, canonical closed-set ordering,
//! exact zero-slack norm-bound validation, `Lnp22VeParameterSet` preset construction and refusal guards, and
//! thread-local `Drop` zeroization observers for [`super`].

#![allow(clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::{
    MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES, MIN_LNP22_REGIME_A_PROOF_BYTES,
    MIN_LNP22_REGIME_B_PROOF_BYTES, VerifierForm,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopModulusRing, AbdlopModulusRingConstructorParams,
    AbdlopModulusRingSource, AbdlopParameterSet, AbdlopParameterSetConstructorParams,
};
use crate::c12_mp_kem::C12MpPresetProfile;
use crate::mlwe_envelope_pop::{MAX_MLWE_NU_ENV, MIN_MLWE_NU_ENV, MlweParameterPreset};
use crate::ntt_ring::{
    CyclotomicDegree, MAX_SECRET_PACKED_BOUND, ModulusSplittingKind, PrimeRingDescriptor,
    PrimeRingDescriptorConstructorParams,
};

use super::{
    ERASED_RZ_EXACT_NORM_CLAIM_COUNT, Lnp22VeConformanceCheck, Lnp22VeExactNormBounds,
    Lnp22VeExactNormBoundsConstructorParamsOverrides, Lnp22VeExactNormClaimKind,
    Lnp22VeHintInvariantKind, Lnp22VeParameterPreset, Lnp22VeParameterSet,
    Lnp22VeParameterSetConstructorParamsOverrides, Lnp22VeProverError, Lnp22VeWireSection,
    MAX_LNP22_VE_E_REST_LEN, MAX_LNP22_VE_MODULE_RANK, MAX_LNP22_VE_REJECTION_TRIALS,
    MIN_LNP22_VE_E_REST_LEN, MIN_LNP22_VE_MODULE_RANK, PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT,
    build_lnp22_ve_exact_norm_bounds_constructor_params, build_lnp22_ve_parameter_set,
    build_lnp22_ve_parameter_set_constructor_params,
};

const MAX_SCRUBBED_OBSERVATIONS: usize = 64;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SCRUBBED_CLEARED_CONTAINERS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

#[must_use]
pub(super) struct ScrubbedObservationGuard;

impl Drop for ScrubbedObservationGuard {
    fn drop(&mut self) {
        ARMED.with(|armed| armed.set(false));
        SCRUBBED_CLEARED_CONTAINERS.with(|cell| cell.borrow_mut().clear());
    }
}

pub(super) fn observe_scrubbed_container_cleared(label: &'static str) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_CLEARED_CONTAINERS.with(|cell| {
        let mut store = cell.borrow_mut();
        if store.len() < MAX_SCRUBBED_OBSERVATIONS {
            store.push(label);
        }
    });
}

pub(super) fn clear_scrubbed_observations() -> ScrubbedObservationGuard {
    ARMED.with(|armed| armed.set(true));
    SCRUBBED_CLEARED_CONTAINERS.with(|cell| cell.borrow_mut().clear());
    ScrubbedObservationGuard
}

pub(super) fn take_scrubbed_cleared_containers() -> Vec<&'static str> {
    ARMED.with(|armed| armed.set(false));
    SCRUBBED_CLEARED_CONTAINERS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
}

/// Covers: CD-01, CD-02, CR-09, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN, BRANCH-CLOSED-IDENTIFIER-NAME-UNKNOWN
/// Contract: Lnp22VeParameterPreset, Lnp22VeHintInvariantKind, Lnp22VeExactNormClaimKind, and Lnp22VeWireSection expose exact spellings, tags, projections, and fail-closed try_from_name / TryFrom<&str> admission.
/// Arrange: ALL slices for all four closed identifiers plus unrecognized counterfactual boundary names.
/// Act: evaluate metadata projections, round-trip every ALL spelling through try_from_name and TryFrom<&str>, and invoke try_from_name on unknown names.
/// Assert: tags span 1..=N without gaps, preset profile/regime/verifier-form projections match Cat3/Cat5 and Alternative D rules, claim counts are 7 and 5, and unknown names return exact typed errors.
#[test]
fn closed_identifiers_metadata_projections_and_name_admission_cover_known_and_unknown() {
    // Arrange
    let presets = Lnp22VeParameterPreset::ALL;
    let hints = Lnp22VeHintInvariantKind::ALL;
    let claims = Lnp22VeExactNormClaimKind::ALL;
    let sections = Lnp22VeWireSection::ALL;

    // Act
    let preset_checks: Vec<_> = presets
        .iter()
        .map(|p| {
            (
                p.tag(),
                p.c12_preset_profile(),
                p.mlwe_parameter_preset(),
                p.binding_regime(),
            )
        })
        .collect();
    let cat3_admits_alt_d = Lnp22VeParameterPreset::SubgaussianCat3RegimeB
        .admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeB);
    let cat5_b_admits_alt_d = (
        Lnp22VeParameterPreset::SubgaussianCat5RegimeB
            .admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeB),
        Lnp22VeParameterPreset::SubgaussianCat5RegimeB
            .admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeA),
    );
    let cat5_a_admits_alt_d = (
        Lnp22VeParameterPreset::CauchySchwarzCat5RegimeA
            .admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeA),
        Lnp22VeParameterPreset::CauchySchwarzCat5RegimeA
            .admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeB),
    );
    let unknown_preset = Lnp22VeParameterPreset::try_from_name("cat1_ntru_regime_b");
    let unknown_hint = Lnp22VeHintInvariantKind::try_from("unhinted");
    let unknown_claim = Lnp22VeExactNormClaimKind::try_from_name("approx_slack_claim");
    let unknown_section = Lnp22VeWireSection::try_from("trailing_garbage");

    // Assert
    assert_eq!(presets.len(), 8);
    assert_eq!(
        preset_checks[0],
        (
            1_u8,
            C12MpPresetProfile::Cat3SubgaussianFo,
            MlweParameterPreset::Cat3SubgaussianFo,
            AbdlopBindingRegime::CompressingRegimeB
        )
    );
    assert_eq!(
        preset_checks[7],
        (
            8_u8,
            C12MpPresetProfile::Cat5CauchySchwarzZeroError,
            MlweParameterPreset::Cat5CauchySchwarzZeroError,
            AbdlopBindingRegime::StatisticallyBindingRegimeA
        )
    );
    assert!(!cat3_admits_alt_d);
    assert_eq!(cat5_b_admits_alt_d, (true, false));
    assert_eq!(cat5_a_admits_alt_d, (true, false));
    assert_eq!(
        (
            hints[0].exact_norm_claim_count(),
            hints[1].exact_norm_claim_count(),
            hints[0].claim_kinds().len(),
            hints[1].claim_kinds().len(),
        ),
        (
            ERASED_RZ_EXACT_NORM_CLAIM_COUNT,
            PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT,
            7,
            5,
        )
    );
    assert!(
        !hints[0]
            .claim_kinds()
            .contains(&Lnp22VeExactNormClaimKind::OrthogonalInvariantWPerp)
    );
    assert!(
        hints[1]
            .claim_kinds()
            .contains(&Lnp22VeExactNormClaimKind::OrthogonalInvariantWPerp)
    );

    fn assert_closed_set_roundtrip<T>(
        items: &[T],
        tag_fn: fn(T) -> u8,
        name_fn: fn(T) -> &'static str,
        from_name_fn: fn(&str) -> Result<T, Lnp22VeProverError>,
    ) where
        T: Copy
            + PartialEq
            + std::fmt::Debug
            + for<'a> TryFrom<&'a str, Error = Lnp22VeProverError>,
    {
        for (idx, item) in items.iter().copied().enumerate() {
            assert_eq!(usize::from(tag_fn(item)), idx + 1);
            assert_eq!(from_name_fn(name_fn(item)), Ok(item));
            assert_eq!(T::try_from(name_fn(item)), Ok(item));
        }
    }
    for p in presets {
        assert!(p.admits_verifier_form(p.primary_verifier_form()));
    }
    assert_closed_set_roundtrip(
        &presets,
        Lnp22VeParameterPreset::tag,
        Lnp22VeParameterPreset::name,
        Lnp22VeParameterPreset::try_from_name,
    );
    assert_closed_set_roundtrip(
        &hints,
        Lnp22VeHintInvariantKind::tag,
        Lnp22VeHintInvariantKind::name,
        Lnp22VeHintInvariantKind::try_from_name,
    );
    assert_closed_set_roundtrip(
        &claims,
        Lnp22VeExactNormClaimKind::tag,
        Lnp22VeExactNormClaimKind::name,
        Lnp22VeExactNormClaimKind::try_from_name,
    );
    assert_closed_set_roundtrip(
        &sections,
        Lnp22VeWireSection::tag,
        Lnp22VeWireSection::name,
        Lnp22VeWireSection::try_from_name,
    );
    assert_eq!(
        unknown_preset,
        Err(Lnp22VeProverError::UnknownParameterPresetName {
            unrecognized_name: "cat1_ntru_regime_b".to_owned(),
        })
    );
    assert_eq!(
        unknown_hint,
        Err(Lnp22VeProverError::UnknownHintInvariantKindName {
            unrecognized_name: "unhinted".to_owned(),
        })
    );
    assert_eq!(
        unknown_claim,
        Err(Lnp22VeProverError::UnknownExactNormClaimKindName {
            unrecognized_name: "approx_slack_claim".to_owned(),
        })
    );
    assert_eq!(
        unknown_section,
        Err(Lnp22VeProverError::UnknownWireSectionName {
            unrecognized_name: "trailing_garbage".to_owned(),
        })
    );
} // closed_identifiers_metadata_projections_and_name_admission_cover_known_and_unknown

/// Covers: CR-09, X29, BRANCH-CLOSED-SET-ORDER
/// Contract: PartialOrd/Ord on Lnp22VeParameterPreset, Lnp22VeHintInvariantKind, Lnp22VeExactNormClaimKind, Lnp22VeWireSection, Lnp22VeConformanceCheck, and Lnp22VeExactNormBounds reproduces strict declaration and field order.
/// Arrange: reversed ALL slices for all five closed enums and two distinct Lnp22VeExactNormBounds instances differing in max_stream_noise_l2_squared.
/// Act: insert reversed ALL slices into BTreeSet and compare the two Lnp22VeExactNormBounds values.
/// Assert: every BTreeSet yields ALL verbatim with strictly ascending tags, and smaller norm bounds sort strictly before larger norm bounds.
#[test]
fn closed_sets_and_exact_norm_bounds_order_deterministically() {
    fn reversed_btree<T: Copy + Ord>(all: &[T]) -> Vec<T> {
        all.iter()
            .copied()
            .rev()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    let make_bounds = |noise_l2: u128| {
        Lnp22VeExactNormBounds::try_new(build_lnp22_ve_exact_norm_bounds_constructor_params(
            Lnp22VeExactNormBoundsConstructorParamsOverrides {
                max_stream_noise_l2_squared: Some(noise_l2),
                ..Default::default()
            },
        ))
        .expect("norm bounds valid")
    };

    // Arrange
    let (low_bounds, high_bounds) = (make_bounds(1_000), make_bounds(2_000));

    // Act
    let set_presets = reversed_btree(&Lnp22VeParameterPreset::ALL);
    let set_hints = reversed_btree(&Lnp22VeHintInvariantKind::ALL);
    let set_claims = reversed_btree(&Lnp22VeExactNormClaimKind::ALL);
    let set_sections = reversed_btree(&Lnp22VeWireSection::ALL);
    let set_checks = reversed_btree(&Lnp22VeConformanceCheck::ALL);

    // Assert
    assert_eq!(set_presets, Lnp22VeParameterPreset::ALL);
    assert_eq!(set_hints, Lnp22VeHintInvariantKind::ALL);
    assert_eq!(set_claims, Lnp22VeExactNormClaimKind::ALL);
    assert_eq!(set_sections, Lnp22VeWireSection::ALL);
    assert_eq!(set_checks, Lnp22VeConformanceCheck::ALL);
    assert!(low_bounds < high_bounds);
} // closed_sets_and_exact_norm_bounds_order_deterministically

/// Covers: X29, BRANCH-NORM-BOUNDS-INVALID, BRANCH-NORM-BOUNDS-VALID
/// Contract: Lnp22VeExactNormBounds::try_new admits positive wrap-free L_inf and squared L_2 thresholds and refuses zero, inverted, or wraparound-prone bounds.
/// Arrange: valid Cat3 norm bounds plus counterfactual overrides violating zero L_inf, credential < a_head, 16 * credential_linf > p - 5, coset > MAX_SECRET_PACKED_BOUND, zero L_2^2, and credential L_2^2 > ((p - 5) / 16)^2.
/// Act: invoke Lnp22VeExactNormBounds::try_new on the valid configuration and each invalid override.
/// Assert: valid configuration succeeds with exact getter round-trip, and every invalid override returns Err(Lnp22VeProverError::ExactNormThresholdInvalid).
#[test]
fn exact_norm_bounds_try_new_validates_wrap_free_ceilings_and_refuses_invalid_thresholds() {
    // Arrange
    const CAT3_STAT_MODULUS: u64 = 1_073_741_789;
    let cred_ceil = u128::from((CAT3_STAT_MODULUS - 5) / 16);
    let valid_params = build_lnp22_ve_exact_norm_bounds_constructor_params(
        Lnp22VeExactNormBoundsConstructorParamsOverrides::default(),
    );
    let invalid_overrides = [
        Lnp22VeExactNormBoundsConstructorParamsOverrides {
            max_a_head_linf: Some(0),
            ..Default::default()
        },
        Lnp22VeExactNormBoundsConstructorParamsOverrides {
            max_a_head_linf: Some(1_000),
            max_credential_linf: Some(999),
            ..Default::default()
        },
        Lnp22VeExactNormBoundsConstructorParamsOverrides {
            modulus: Some(CAT3_STAT_MODULUS),
            max_credential_linf: Some((CAT3_STAT_MODULUS - 5) / 16 + 1),
            ..Default::default()
        },
        Lnp22VeExactNormBoundsConstructorParamsOverrides {
            max_coset_r_linf: Some(MAX_SECRET_PACKED_BOUND + 1),
            ..Default::default()
        },
        Lnp22VeExactNormBoundsConstructorParamsOverrides {
            max_phi1_l2_squared: Some(0),
            ..Default::default()
        },
        Lnp22VeExactNormBoundsConstructorParamsOverrides {
            modulus: Some(CAT3_STAT_MODULUS),
            max_credential_l2_squared: Some(cred_ceil * cred_ceil + 1),
            ..Default::default()
        },
    ];

    // Act
    let ok_bounds = Lnp22VeExactNormBounds::try_new(valid_params);
    let refusals: Vec<_> = invalid_overrides
        .into_iter()
        .map(|ov| {
            Lnp22VeExactNormBounds::try_new(build_lnp22_ve_exact_norm_bounds_constructor_params(ov))
        })
        .collect();

    // Assert
    let bounds = ok_bounds.expect("default Cat3 exact norm bounds succeed");
    assert!(bounds.max_a_head_linf() > 0);
    assert!(bounds.max_credential_linf() >= bounds.max_a_head_linf());
    assert!(bounds.max_coset_r_linf() <= MAX_SECRET_PACKED_BOUND);
    assert!(bounds.max_w_perp_l2_squared() > 0);
    for refusal in refusals {
        assert_eq!(refusal, Err(Lnp22VeProverError::ExactNormThresholdInvalid));
    }
} // exact_norm_bounds_try_new_validates_wrap_free_ceilings_and_refuses_invalid_thresholds

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-PARAMETER-SET-VALID-AND-PRESETS, BRANCH-PARAMETER-SET-RING-FORM-OR-DIMENSION-INVALID, BRANCH-PARAMETER-SET-ABDLOP-SCALE-OR-WIRE-INVALID
/// Contract: Lnp22VeParameterSet::from_preset succeeds across all 8 presets within protocol_products wire bounds, and Lnp22VeParameterSet::try_new refuses invalid ring/form/dimension/ABDLOP/wrap-free/rejection-budget parameters.
/// Arrange: Lnp22VeParameterPreset::ALL plus invalid overrides for Subring128, FullSplittingOneModSixteen, conjunctive primary VerifierForm, category/regime mismatch, out-of-bounds dimensions, single-prime ABDLOP, wrong m1/ell, insufficient wrap-free modulus, and out-of-bounds rejection trials.
/// Act: construct every preset via from_preset and call try_new on each counterfactual invalid configuration.
/// Assert: all 8 presets produce wire lengths inside Regime B (16384..=524288) or Regime A (32768..=1048576) bounds and active claim lookups succeed, while every invalid configuration returns its specific Lnp22VeProverError variant.
#[test]
fn parameter_set_presets_and_try_new_enforce_ring_dimension_abdlop_wrap_free_and_wire_invariants() {
    // Arrange
    let base_ps =
        build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides::default());
    let subring_payload = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
        degree: CyclotomicDegree::Subring128,
        modulus: 257,
    })
    .expect("257 subring valid");
    let full_split_payload = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
        degree: CyclotomicDegree::Primary256,
        modulus: 12_289,
    })
    .expect("12289 full-splitting ring valid");
    let single_prime_abdlop = {
        let ab = base_ps.abdlop();
        let mod_ring = AbdlopModulusRing::try_new(AbdlopModulusRingConstructorParams {
            source: AbdlopModulusRingSource::SinglePrime(base_ps.payload_ring().clone()),
        })
        .expect("single prime modulus ring valid");
        AbdlopParameterSet::try_new(AbdlopParameterSetConstructorParams {
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring: mod_ring,
            ajtai_rows_n: 2,
            ajtai_cols_m1: ab.ajtai_cols_m1(),
            bdlop_rows_ell: ab.bdlop_rows_ell(),
            randomness_cols_m2: 4,
            randomness_bound_nu: ab.randomness_bound_nu(),
            d_cut_bits: 0,
            gamma_cut: 0,
            challenge_kappa: ab.challenge_kappa(),
            challenge_eta: ab.challenge_eta(),
            projection_rows: ab.projection_rows(),
            garbage_boost_lambda: ab.garbage_boost_lambda(),
            stat_binding_b_bar: None,
            stdev_s1: ab.stdev_s1(),
            stdev_s2: ab.stdev_s2(),
            stdev_projection: ab.stdev_projection(),
            max_z1_l2_squared: ab.max_z1_l2_squared(),
            max_z2_l2_squared: ab.max_z2_l2_squared(),
            max_projection_l2_squared: ab.max_projection_l2_squared(),
        })
        .expect("single-prime abdlop valid")
    };
    let huge_phi1_bounds =
        Lnp22VeExactNormBounds::try_new(build_lnp22_ve_exact_norm_bounds_constructor_params(
            Lnp22VeExactNormBoundsConstructorParamsOverrides {
                max_phi1_l2_squared: Some(u128::MAX / 4),
                ..Lnp22VeExactNormBoundsConstructorParamsOverrides::default()
            },
        ))
        .expect("huge phi1 norm bound valid");

    fn ov(
        mutate: impl FnOnce(&mut Lnp22VeParameterSetConstructorParamsOverrides),
    ) -> Lnp22VeParameterSetConstructorParamsOverrides {
        let mut out = Lnp22VeParameterSetConstructorParamsOverrides::default();
        mutate(&mut out);
        out
    }
    let invalid_cases = [
        (
            "subring_degree",
            ov(|o| o.payload_ring = Some(subring_payload)),
            Lnp22VeProverError::PrimaryDegreeRequired {
                actual_degree: CyclotomicDegree::Subring128,
            },
        ),
        (
            "non_five_mod_eight_splitting",
            ov(|o| o.payload_ring = Some(full_split_payload)),
            Lnp22VeProverError::ModulusSplittingNotFiveModEight {
                modulus: 12_289,
                actual_kind: ModulusSplittingKind::IncompleteNttNative,
            },
        ),
        (
            "conjunctive_primary_form",
            ov(|o| o.primary_verifier_form = Some(VerifierForm::AlternativeDConjunctiveRegimeB)),
            Lnp22VeProverError::UnsupportedVerifierForm {
                verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            },
        ),
        (
            "category_mismatch",
            ov(|o| o.capability_choice = Some(AlgebraicCapabilityChoice::ModuleLweCat5)),
            Lnp22VeProverError::CategoryVerifierMismatch {
                expected_capability: AlgebraicCapabilityChoice::ModuleLweCat5,
                verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
        ),
        (
            "binding_regime_mismatch",
            ov(|o| {
                o.capability_choice = Some(AlgebraicCapabilityChoice::ModuleLweCat3);
                o.primary_verifier_form = Some(VerifierForm::Lnp22VeCat3RegimeA);
            }),
            Lnp22VeProverError::BindingRegimeMismatch {
                expected_regime: AbdlopBindingRegime::StatisticallyBindingRegimeA,
                actual_regime: AbdlopBindingRegime::CompressingRegimeB,
            },
        ),
        (
            "module_rank_below_min",
            ov(|o| o.module_rank = Some(MIN_LNP22_VE_MODULE_RANK - 1)),
            Lnp22VeProverError::ModuleRankOutOfBounds {
                min_rank: MIN_LNP22_VE_MODULE_RANK,
                max_rank: MAX_LNP22_VE_MODULE_RANK,
                actual_rank: MIN_LNP22_VE_MODULE_RANK - 1,
            },
        ),
        (
            "module_rank_above_max",
            ov(|o| o.module_rank = Some(MAX_LNP22_VE_MODULE_RANK + 1)),
            Lnp22VeProverError::ModuleRankOutOfBounds {
                min_rank: MIN_LNP22_VE_MODULE_RANK,
                max_rank: MAX_LNP22_VE_MODULE_RANK,
                actual_rank: MAX_LNP22_VE_MODULE_RANK + 1,
            },
        ),
        (
            "e_rest_len_below_min",
            ov(|o| o.e_rest_len = Some(MIN_LNP22_VE_E_REST_LEN - 1)),
            Lnp22VeProverError::CredentialTailDimensionOutOfBounds {
                min_len: MIN_LNP22_VE_E_REST_LEN,
                max_len: MAX_LNP22_VE_E_REST_LEN,
                actual_len: MIN_LNP22_VE_E_REST_LEN - 1,
            },
        ),
        (
            "e_rest_len_above_max",
            ov(|o| o.e_rest_len = Some(MAX_LNP22_VE_E_REST_LEN + 1)),
            Lnp22VeProverError::CredentialTailDimensionOutOfBounds {
                min_len: MIN_LNP22_VE_E_REST_LEN,
                max_len: MAX_LNP22_VE_E_REST_LEN,
                actual_len: MAX_LNP22_VE_E_REST_LEN + 1,
            },
        ),
        (
            "nu_env_below_min",
            ov(|o| o.nu_env = Some(2)),
            Lnp22VeProverError::RecipientRankOutOfBounds {
                min_nu_env: MIN_MLWE_NU_ENV,
                max_nu_env: MAX_MLWE_NU_ENV,
                actual_nu_env: 2,
            },
        ),
        (
            "single_prime_abdlop",
            ov(|o| o.abdlop = Some(single_prime_abdlop)),
            Lnp22VeProverError::AbdlopConfigurationInvalid,
        ),
        (
            "m1_hint_claim_count_mismatch",
            ov(|o| o.hint_invariant_kind = Some(Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal)),
            Lnp22VeProverError::AbdlopConfigurationInvalid,
        ),
        (
            "wrap_free_modulus_too_small",
            ov(|o| o.norm_bounds = Some(huge_phi1_bounds)),
            Lnp22VeProverError::WrapFreeModulusTooSmall {
                claim_kind: Lnp22VeExactNormClaimKind::LinearInvariantPhi1,
                bound_squared: u128::MAX / 4,
                projection_l2_bound_squared: base_ps.abdlop().max_projection_l2_squared(),
                modulus: base_ps.abdlop().modulus_ring().modulus(),
            },
        ),
        (
            "rejection_trials_above_max",
            ov(|o| o.max_rejection_trials = Some(MAX_LNP22_VE_REJECTION_TRIALS + 1)),
            Lnp22VeProverError::RejectionBudgetOutOfBounds {
                min_trials: 1,
                max_trials: MAX_LNP22_VE_REJECTION_TRIALS,
                actual_trials: MAX_LNP22_VE_REJECTION_TRIALS + 1,
            },
        ),
    ];

    // Act
    let built_presets: Vec<Lnp22VeParameterSet> = Lnp22VeParameterPreset::ALL
        .iter()
        .copied()
        .map(|preset| Lnp22VeParameterSet::from_preset(preset).expect("verified preset builds"))
        .collect();
    let refusal_outcomes: Vec<(
        &str,
        Result<Lnp22VeParameterSet, Lnp22VeProverError>,
        Lnp22VeProverError,
    )> = invalid_cases
        .into_iter()
        .map(|(label, overrides, expected)| {
            let actual = Lnp22VeParameterSet::try_new(
                build_lnp22_ve_parameter_set_constructor_params(overrides),
            );
            (label, actual, expected)
        })
        .collect();

    // Assert
    for (preset, ps) in Lnp22VeParameterPreset::ALL
        .iter()
        .copied()
        .zip(&built_presets)
    {
        assert_eq!(ps.binding_regime(), preset.binding_regime());
        assert_eq!(ps.primary_verifier_form(), preset.primary_verifier_form());
        assert!(ps.kem_message_scale() > 2 * ps.max_kem_noise());
        assert!(ps.z1_signed_pack_bits() >= 2);
        assert!(ps.projection_signed_pack_bits() >= 2);
        assert!(ps.challenge_signed_pack_bits() >= 2);
        match ps.binding_regime() {
            AbdlopBindingRegime::CompressingRegimeB => {
                assert!(
                    (MIN_LNP22_REGIME_B_PROOF_BYTES..=MAX_LNP22_REGIME_B_PROOF_BYTES)
                        .contains(&ps.encoded_proof_byte_length())
                );
                assert!(ps.hint_signed_pack_bits() >= 2);
            }
            AbdlopBindingRegime::StatisticallyBindingRegimeA => {
                assert!(
                    (MIN_LNP22_REGIME_A_PROOF_BYTES..=MAX_LNP22_REGIME_A_PROOF_BYTES)
                        .contains(&ps.encoded_proof_byte_length())
                );
            }
        }
        for claim in ps.hint_invariant_kind().claim_kinds().iter().copied() {
            assert!(ps.claim_bound_l2_squared(claim).is_some());
        }
        assert_eq!(
            ps.claim_bound_l2_squared(Lnp22VeExactNormClaimKind::OrthogonalInvariantWPerp),
            None
        );
    }
    for (label, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "case {label}");
    }
} // parameter_set_presets_and_try_new_enforce_ring_dimension_abdlop_wrap_free_and_wire_invariants
