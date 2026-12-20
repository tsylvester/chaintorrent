//! Unit tests proving closed-identifier metadata, boundary spelling admission, envelope-algebra security-category
//! projection, canonical closed-set ordering, and thread-local `Drop` zeroization observers for [`super`].

#![allow(clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    MlweEnvelopePopError, MlwePackedComponent, MlweParameterPreset, MlweSecurityCategory,
};
use super::mock_conformance::MlweEnvelopePopConformanceCheck;

const MAX_SCRUBBED_CONTAINER_OBSERVATIONS: usize = 64;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SCRUBBED_CLEARED_CONTAINERS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn observe_scrubbed_container_cleared(label: &'static str) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_CLEARED_CONTAINERS.with(|cell| {
        let mut entries = cell.borrow_mut();
        if entries.len() < MAX_SCRUBBED_CONTAINER_OBSERVATIONS {
            entries.push(label);
        }
    });
}

#[must_use]
pub(super) struct ScrubbedObservationGuard;

impl Drop for ScrubbedObservationGuard {
    fn drop(&mut self) {
        ARMED.with(|armed| armed.set(false));
        SCRUBBED_CLEARED_CONTAINERS.with(|cell| cell.borrow_mut().clear());
    }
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

/// Covers: CR-04@v2, LC-08, BRANCH-SECURITY-CATEGORY-METADATA, BRANCH-SECURITY-CATEGORY-NAME-KNOWN, BRANCH-SECURITY-CATEGORY-NAME-UNKNOWN
/// Contract: MlweSecurityCategory::name, tag, default_nu_env, try_from_name, and TryFrom<&str> map Cat3 and Cat5 and refuse unknown names.
/// Arrange: MlweSecurityCategory::ALL and counterfactual unrecognized spelling "mlwe_cat1".
/// Act: evaluate (name, tag, default_nu_env) on Cat3 and Cat5 and call try_from_name and TryFrom<&str> on known and unknown spellings.
/// Assert: Cat3 is ("mlwe_cat3", 1, 4), Cat5 is ("mlwe_cat5", 2, 6), known spellings round-trip, and "mlwe_cat1" returns UnknownSecurityCategoryName.
#[test]
fn mlwe_security_category_metadata_and_name_admission_cover_known_and_unknown() {
    // Arrange
    let all = MlweSecurityCategory::ALL;
    let unknown = "mlwe_cat1";

    // Act
    let meta = [
        (all[0].name(), all[0].tag(), all[0].default_nu_env()),
        (all[1].name(), all[1].tag(), all[1].default_nu_env()),
    ];
    let known_cat3 = (
        MlweSecurityCategory::try_from_name("mlwe_cat3"),
        MlweSecurityCategory::try_from("mlwe_cat3"),
    );
    let known_cat5 = (
        MlweSecurityCategory::try_from_name("mlwe_cat5"),
        MlweSecurityCategory::try_from("mlwe_cat5"),
    );
    let refused = MlweSecurityCategory::try_from_name(unknown);

    // Assert
    assert_eq!(meta, [("mlwe_cat3", 1_u8, 4), ("mlwe_cat5", 2_u8, 6)]);
    assert_eq!(
        known_cat3,
        (
            Ok(MlweSecurityCategory::Cat3),
            Ok(MlweSecurityCategory::Cat3)
        )
    );
    assert_eq!(
        known_cat5,
        (
            Ok(MlweSecurityCategory::Cat5),
            Ok(MlweSecurityCategory::Cat5)
        )
    );
    assert_eq!(
        refused,
        Err(MlweEnvelopePopError::UnknownSecurityCategoryName {
            unrecognized_name: String::from("mlwe_cat1"),
        })
    );
} // mlwe_security_category_metadata_and_name_admission_cover_known_and_unknown

/// Covers: CR-04@v2, LC-08, BRANCH-SECURITY-CATEGORY-FROM-ALGEBRA-ADMITTED, BRANCH-SECURITY-CATEGORY-FROM-ALGEBRA-REFUSED
/// Contract: MlweSecurityCategory::try_from_envelope_algebra admits Module-LWE recipient algebras and refuses pairing and pairwise ML-KEM algebras.
/// Arrange: all 7 closed EnvelopeAlgebraIdentifier variants.
/// Act: evaluate MlweSecurityCategory::try_from_envelope_algebra across all 7 variants.
/// Assert: ModuleLweCat3 maps to Cat3, ModuleLweCat5 and DualModuleLweBls12_381 map to Cat5, and all 4 non-MLWE algebras return UnsupportedEnvelopeAlgebra.
#[test]
fn mlwe_security_category_try_from_envelope_algebra_partitions_all_closed_algebras() {
    // Arrange
    let admitted = [
        (
            EnvelopeAlgebraIdentifier::ModuleLweCat3,
            MlweSecurityCategory::Cat3,
        ),
        (
            EnvelopeAlgebraIdentifier::ModuleLweCat5,
            MlweSecurityCategory::Cat5,
        ),
        (
            EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            MlweSecurityCategory::Cat5,
        ),
    ];
    let refused = [
        EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        EnvelopeAlgebraIdentifier::ElGamalBn254,
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
    ];

    // Act
    let admitted_results: Vec<_> = admitted
        .iter()
        .map(|&(alg, _)| MlweSecurityCategory::try_from_envelope_algebra(alg))
        .collect();
    let refused_results: Vec<_> = refused
        .iter()
        .map(|&alg| MlweSecurityCategory::try_from_envelope_algebra(alg))
        .collect();

    // Assert
    for (idx, &(_, expected)) in admitted.iter().enumerate() {
        assert_eq!(admitted_results[idx], Ok(expected));
    }
    for (idx, &algebra) in refused.iter().enumerate() {
        assert_eq!(
            refused_results[idx],
            Err(MlweEnvelopePopError::UnsupportedEnvelopeAlgebra { algebra })
        );
    }
} // mlwe_security_category_try_from_envelope_algebra_partitions_all_closed_algebras

/// Covers: CR-04@v2, LC-08, BRANCH-PRESET-METADATA, BRANCH-PRESET-NAME-KNOWN, BRANCH-PRESET-NAME-UNKNOWN
/// Contract: MlweParameterPreset::name, tag, security_category, try_from_name, and TryFrom<&str> map all 4 presets and refuse unknown spellings.
/// Arrange: MlweParameterPreset::ALL across all 4 presets and counterfactual unknown name "cat1_toy".
/// Act: evaluate (name, tag, security_category) on all 4 presets and invoke try_from_name and TryFrom<&str> on known and unknown spellings.
/// Assert: metadata tuples match specification, all 4 spellings round-trip, and "cat1_toy" returns UnknownParameterPresetName.
#[test]
fn mlwe_parameter_preset_metadata_and_name_admission_cover_known_and_unknown() {
    // Arrange
    let all = MlweParameterPreset::ALL;
    let unknown = "cat1_toy";

    // Act
    let meta: Vec<_> = all
        .iter()
        .map(|p| (p.name(), p.tag(), p.security_category()))
        .collect();
    let round_trips: Vec<_> = all
        .iter()
        .map(|p| {
            (
                MlweParameterPreset::try_from_name(p.name()),
                MlweParameterPreset::try_from(p.name()),
            )
        })
        .collect();
    let refused = MlweParameterPreset::try_from_name(unknown);

    // Assert
    assert_eq!(
        meta,
        vec![
            ("cat3_subgaussian_fo", 1_u8, MlweSecurityCategory::Cat3),
            (
                "cat3_cauchy_schwarz_zero_error",
                2_u8,
                MlweSecurityCategory::Cat3
            ),
            ("cat5_subgaussian_fo", 3_u8, MlweSecurityCategory::Cat5),
            (
                "cat5_cauchy_schwarz_zero_error",
                4_u8,
                MlweSecurityCategory::Cat5
            ),
        ]
    );
    for (idx, (by_fn, by_trait)) in round_trips.into_iter().enumerate() {
        assert_eq!(by_fn, Ok(all[idx]));
        assert_eq!(by_trait, Ok(all[idx]));
    }
    assert_eq!(
        refused,
        Err(MlweEnvelopePopError::UnknownParameterPresetName {
            unrecognized_name: String::from("cat1_toy"),
        })
    );
} // mlwe_parameter_preset_metadata_and_name_admission_cover_known_and_unknown

/// Covers: CR-04@v2, BRANCH-PACKED-COMPONENT-METADATA, BRANCH-PACKED-COMPONENT-NAME-KNOWN, BRANCH-PACKED-COMPONENT-NAME-UNKNOWN
/// Contract: MlwePackedComponent::name, tag, try_from_name, and TryFrom<&str> map all 6 packed components and refuse unknown names.
/// Arrange: MlwePackedComponent::ALL across all 6 components and counterfactual unknown spelling "raw_secret_e_b".
/// Act: evaluate (name, tag) across ALL and invoke try_from_name and TryFrom<&str> across known and unknown spellings.
/// Assert: tags ascend 1..=6 with exact spellings, all 6 spellings round-trip, and "raw_secret_e_b" returns UnknownPackedComponentName.
#[test]
fn mlwe_packed_component_metadata_and_name_admission_cover_known_and_unknown() {
    // Arrange
    let all = MlwePackedComponent::ALL;
    let unknown = "raw_secret_e_b";

    // Act
    let meta: Vec<_> = all.iter().map(|c| (c.name(), c.tag())).collect();
    let round_trips: Vec<_> = all
        .iter()
        .map(|c| {
            (
                MlwePackedComponent::try_from_name(c.name()),
                MlwePackedComponent::try_from(c.name()),
            )
        })
        .collect();
    let refused = MlwePackedComponent::try_from_name(unknown);

    // Assert
    assert_eq!(
        meta,
        vec![
            ("public_vector_t_b", 1_u8),
            ("secret_key_s_b", 2_u8),
            ("kem_ciphertext_ct_kem", 3_u8),
            ("payload_stream_ct_pay", 4_u8),
            ("credential_e_rest", 5_u8),
            ("wrap_coins", 6_u8),
        ]
    );
    for (idx, (by_fn, by_trait)) in round_trips.into_iter().enumerate() {
        assert_eq!(by_fn, Ok(all[idx]));
        assert_eq!(by_trait, Ok(all[idx]));
    }
    assert_eq!(
        refused,
        Err(MlweEnvelopePopError::UnknownPackedComponentName {
            unrecognized_name: String::from("raw_secret_e_b"),
        })
    );
} // mlwe_packed_component_metadata_and_name_admission_cover_known_and_unknown

/// Covers: CR-04@v2, LC-08, BRANCH-CLOSED-SET-ORDER
/// Contract: MlweSecurityCategory, MlweParameterPreset, MlwePackedComponent, and MlweEnvelopePopConformanceCheck derive canonical Ord matching ALL.
/// Arrange: ALL arrays of all four closed-set identifier types.
/// Act: collect reversed ALL slices into BTreeSet and collect canonical spellings into BTreeSet.
/// Assert: every ALL slice is strictly ascending under Ord and tag, BTreeSet reproduces ALL, and all spellings are distinct.
#[test]
fn closed_sets_satisfy_canonical_ord_tags_and_btreeset_reproduction() {
    // Arrange
    let categories = MlweSecurityCategory::ALL;
    let presets = MlweParameterPreset::ALL;
    let components = MlwePackedComponent::ALL;
    let checks = MlweEnvelopePopConformanceCheck::ALL;

    // Act
    let cat_set: BTreeSet<_> = categories.iter().rev().copied().collect();
    let preset_set: BTreeSet<_> = presets.iter().rev().copied().collect();
    let comp_set: BTreeSet<_> = components.iter().rev().copied().collect();
    let check_set: BTreeSet<_> = checks.iter().rev().copied().collect();
    let check_names: BTreeSet<&'static str> = checks.iter().map(|c| c.name()).collect();

    // Assert
    assert!(
        categories
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        presets
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        components
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(checks.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        cat_set.into_iter().collect::<Vec<_>>(),
        categories.as_slice()
    );
    assert_eq!(
        preset_set.into_iter().collect::<Vec<_>>(),
        presets.as_slice()
    );
    assert_eq!(
        comp_set.into_iter().collect::<Vec<_>>(),
        components.as_slice()
    );
    assert_eq!(check_set.into_iter().collect::<Vec<_>>(), checks.as_slice());
    assert_eq!(check_names.len(), 7);
} // closed_sets_satisfy_canonical_ord_tags_and_btreeset_reproduction
