//! Unit tests for closed identifiers and `Argon2id` parameter validation in [`super`].

use std::collections::BTreeSet;

use super::{
    ARGON2ID_OUTPUT_BYTE_LENGTH, ARGON2ID_SALT_BYTE_LENGTH, ARGON2ID_VERSION_TAG,
    Argon2idOverrideField, Argon2idParameterSet, Argon2idParameterSetConstructorParams,
    Argon2idParameterSetConstructorParamsOverrides, Argon2idPresetIdentifier,
    CustodyUpgradeVersionPolicy, HIGH_ASSURANCE_256MIB_LANES, HIGH_ASSURANCE_256MIB_MEMORY_KIB,
    HIGH_ASSURANCE_256MIB_TIME_COST, IdentityStageSettings, IdentityStageSettingsDomain,
    IdentityStageSettingsError, IdentityStageSettingsField, IdentityStageSettingsSchemaVersion,
    LOW_RAM_19MIB_LANES, LOW_RAM_19MIB_MEMORY_KIB, LOW_RAM_19MIB_TIME_COST, MAX_ARGON2ID_LANES,
    MAX_ARGON2ID_MEMORY_KIB, MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB, MAX_ARGON2ID_TIME_COST,
    MIN_ARGON2ID_LANES, MIN_ARGON2ID_MEMORY_KIB, MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
    MIN_ARGON2ID_TIME_COST, STANDARD_64MIB_LANES, STANDARD_64MIB_MEMORY_KIB,
    STANDARD_64MIB_TIME_COST, build_argon2id_parameter_set_constructor_params,
};

fn assert_closed_set_order<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    let reversed: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = reversed.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier enum declares ALL in strictly ascending derived Ord order matching BTreeSet iteration.
/// Arrange: ALL slices of all six closed identifier enums in settings.
/// Act: verify adjacent pair ordering and reverse-inserted BTreeSet order for each enum.
/// Assert: every ALL slice is strictly ascending and equals its BTreeSet iteration order.
#[test]
fn closed_identifier_all_slices_match_strictly_ascending_ord() {
    // Arrange
    let domains = IdentityStageSettingsDomain::ALL;
    let versions = IdentityStageSettingsSchemaVersion::ALL;
    let presets = Argon2idPresetIdentifier::ALL;
    let policies = CustodyUpgradeVersionPolicy::ALL;
    let fields = IdentityStageSettingsField::ALL;
    let override_fields = Argon2idOverrideField::ALL;

    // Act
    assert_closed_set_order(&domains);
    assert_closed_set_order(&versions);
    assert_closed_set_order(&presets);
    assert_closed_set_order(&policies);
    assert_closed_set_order(&fields);
    assert_closed_set_order(&override_fields);

    // Assert
    assert_eq!(domains.len(), 6);
    assert_eq!(versions.len(), 1);
    assert_eq!(presets.len(), 3);
    assert_eq!(policies.len(), 2);
    assert_eq!(fields.len(), 15);
    assert_eq!(override_fields.len(), 3);
} // closed_identifier_all_slices_match_strictly_ascending_ord

/// Covers: XA-01, IW-02, IW-05, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: every closed identifier maps to distinct lowercase snake-case spellings, round-trips try_from_name and TryFrom<&str>, and refuses unknown spellings fail-closed.
/// Arrange: ALL variants of all six closed identifier enums plus an unknown spelling "unrecognized_variant".
/// Act: collect spellings, round-trip every variant through try_from_name and TryFrom<&str>, and test unknown admission on all six enums.
/// Assert: all spellings are distinct, all known variants round-trip identically, and unknown names return exact UnknownIdentifierName or UnsupportedSchemaVersion errors.
#[test]
fn closed_identifiers_round_trip_known_spellings_and_refuse_unknown() {
    // Arrange
    let unknown = "unrecognized_variant";

    // Act
    let domain_names: BTreeSet<&str> = IdentityStageSettingsDomain::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    let field_names: BTreeSet<&str> = IdentityStageSettingsField::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    let override_names: BTreeSet<&str> = Argon2idOverrideField::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    let bad_domain = IdentityStageSettingsDomain::try_from_name(unknown);
    let bad_version = IdentityStageSettingsSchemaVersion::try_from_name(unknown);
    let bad_preset = Argon2idPresetIdentifier::try_from_name(unknown);
    let bad_policy = CustodyUpgradeVersionPolicy::try_from_name(unknown);
    let bad_field = IdentityStageSettingsField::try_from_name(unknown);
    let bad_override = Argon2idOverrideField::try_from_name(unknown);

    // Assert
    assert_eq!(domain_names.len(), IdentityStageSettingsDomain::ALL.len());
    assert_eq!(field_names.len(), IdentityStageSettingsField::ALL.len());
    assert_eq!(override_names.len(), Argon2idOverrideField::ALL.len());
    for v in IdentityStageSettingsDomain::ALL {
        assert_eq!(IdentityStageSettingsDomain::try_from_name(v.name()), Ok(v));
        assert_eq!(IdentityStageSettingsDomain::try_from(v.name()), Ok(v));
    }
    for v in IdentityStageSettingsSchemaVersion::ALL {
        assert_eq!(
            IdentityStageSettingsSchemaVersion::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(
            IdentityStageSettingsSchemaVersion::try_from(v.name()),
            Ok(v)
        );
    }
    for v in Argon2idPresetIdentifier::ALL {
        assert_eq!(Argon2idPresetIdentifier::try_from_name(v.name()), Ok(v));
        assert_eq!(Argon2idPresetIdentifier::try_from(v.name()), Ok(v));
    }
    for v in CustodyUpgradeVersionPolicy::ALL {
        assert_eq!(CustodyUpgradeVersionPolicy::try_from_name(v.name()), Ok(v));
        assert_eq!(CustodyUpgradeVersionPolicy::try_from(v.name()), Ok(v));
    }
    for v in IdentityStageSettingsField::ALL {
        assert_eq!(IdentityStageSettingsField::try_from_name(v.name()), Ok(v));
        assert_eq!(IdentityStageSettingsField::try_from(v.name()), Ok(v));
    }
    for v in Argon2idOverrideField::ALL {
        assert_eq!(Argon2idOverrideField::try_from_name(v.name()), Ok(v));
        assert_eq!(Argon2idOverrideField::try_from(v.name()), Ok(v));
    }
    assert_eq!(
        bad_domain,
        Err(IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::Domain,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        bad_version,
        Err(IdentityStageSettingsError::UnsupportedSchemaVersion {
            version_text: unknown.to_owned(),
        })
    );
    assert_eq!(
        bad_preset,
        Err(IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::Argon2idPreset,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        bad_policy,
        Err(IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::CustodyUpgradePolicy,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        bad_field,
        Err(IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::SettingsField,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        bad_override,
        Err(IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::Argon2idField,
            unrecognized_name: unknown.to_owned(),
        })
    );
} // closed_identifiers_round_trip_known_spellings_and_refuse_unknown

/// Covers: IW-05, XA-01, NF-M13, BRANCH-ARGON2ID-PRESET-PARAMETERS, BRANCH-ARGON2ID-VALID-AND-ACCESSORS
/// Contract: Argon2idPresetIdentifier::parameter_set and Argon2idParameterSet::from_preset map all three presets to exact (m, t, p, m*t) tuples and satisfy try_new.
/// Arrange: Standard64MiB, LowRam19MiB, and HighAssurance256MiB presets.
/// Act: project parameter_set and from_preset for each preset and re-admit each via try_new.
/// Assert: exact memory_kib, time_cost, lanes, memory_time_product_kib, constants, and try_new round-trip equality.
#[test]
fn argon2id_presets_match_declared_triples_and_pass_hard_bounds() {
    // Arrange
    let std_preset = Argon2idPresetIdentifier::Standard64MiB;
    let low_preset = Argon2idPresetIdentifier::LowRam19MiB;
    let high_preset = Argon2idPresetIdentifier::HighAssurance256MiB;

    // Act
    let std_set = Argon2idParameterSet::from_preset(std_preset);
    let low_set = Argon2idParameterSet::from_preset(low_preset);
    let high_set = Argon2idParameterSet::from_preset(high_preset);

    // Assert
    assert_eq!(ARGON2ID_VERSION_TAG, 0x13);
    assert_eq!(ARGON2ID_SALT_BYTE_LENGTH, 32);
    assert_eq!(ARGON2ID_OUTPUT_BYTE_LENGTH, 32);
    assert_eq!(std_set, std_preset.parameter_set());
    assert_eq!(std_set.memory_kib(), STANDARD_64MIB_MEMORY_KIB);
    assert_eq!(std_set.time_cost(), STANDARD_64MIB_TIME_COST);
    assert_eq!(std_set.lanes(), STANDARD_64MIB_LANES);
    assert_eq!(std_set.memory_time_product_kib(), 196_608);
    assert_eq!(low_set, low_preset.parameter_set());
    assert_eq!(low_set.memory_kib(), LOW_RAM_19MIB_MEMORY_KIB);
    assert_eq!(low_set.time_cost(), LOW_RAM_19MIB_TIME_COST);
    assert_eq!(low_set.lanes(), LOW_RAM_19MIB_LANES);
    assert_eq!(low_set.memory_time_product_kib(), 77_824);
    assert_eq!(high_set, high_preset.parameter_set());
    assert_eq!(high_set.memory_kib(), HIGH_ASSURANCE_256MIB_MEMORY_KIB);
    assert_eq!(high_set.time_cost(), HIGH_ASSURANCE_256MIB_TIME_COST);
    assert_eq!(high_set.lanes(), HIGH_ASSURANCE_256MIB_LANES);
    assert_eq!(high_set.memory_time_product_kib(), 786_432);
    for set in [std_set, low_set, high_set] {
        let re_admitted = Argon2idParameterSet::try_new(Argon2idParameterSetConstructorParams {
            memory_kib: set.memory_kib(),
            time_cost: set.time_cost(),
            lanes: set.lanes(),
        });
        assert_eq!(re_admitted, Ok(set));
    }
} // argon2id_presets_match_declared_triples_and_pass_hard_bounds

/// Covers: IW-05, XA-01, NF-M13, BRANCH-ARGON2ID-LANES-OUT-OF-BOUNDS, BRANCH-ARGON2ID-MEMORY-BELOW-LANE-MINIMUM, BRANCH-ARGON2ID-MEMORY-OUT-OF-BOUNDS, BRANCH-ARGON2ID-TIME-OUT-OF-BOUNDS, BRANCH-ARGON2ID-PRODUCT-OUT-OF-BOUNDS, BRANCH-VALIDATE-ARGON2ID-INTAKE
/// Contract: Argon2idParameterSet::try_new and validate_argon2id_intake evaluate bounds in exact order: lanes -> m < 8*p -> memory_kib -> time_cost -> product_kib.
/// Arrange: parameter triples violating each bound in isolation and in overlapping order, plus default IdentityStageSettings.
/// Act: invoke Argon2idParameterSet::try_new and settings.validate_argon2id_intake on each case.
/// Assert: exact error variant and fields match the ordered evaluation contract.
#[test]
fn argon2id_try_new_and_intake_enforce_ordered_hard_bounds() {
    // Arrange
    let settings = IdentityStageSettings::defaults();
    let lanes_zero = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            memory_kib: Some(0),
            time_cost: Some(0),
            lanes: Some(0),
        },
    );
    let lanes_high = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            lanes: Some(MAX_ARGON2ID_LANES.saturating_add(1)),
            ..Default::default()
        },
    );
    let below_lane_min = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            memory_kib: Some(63),
            time_cost: Some(0),
            lanes: Some(8),
        },
    );
    let mem_low = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            memory_kib: Some(MIN_ARGON2ID_MEMORY_KIB.saturating_sub(1)),
            lanes: Some(1),
            ..Default::default()
        },
    );
    let mem_high = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            memory_kib: Some(MAX_ARGON2ID_MEMORY_KIB.saturating_add(1)),
            ..Default::default()
        },
    );
    let time_low = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            time_cost: Some(MIN_ARGON2ID_TIME_COST.saturating_sub(1)),
            ..Default::default()
        },
    );
    let time_high = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            time_cost: Some(MAX_ARGON2ID_TIME_COST.saturating_add(1)),
            ..Default::default()
        },
    );
    let product_high = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            memory_kib: Some(MAX_ARGON2ID_MEMORY_KIB),
            time_cost: Some(5),
            lanes: Some(4),
        },
    );
    let exact_min_product = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            memory_kib: Some(MIN_ARGON2ID_MEMORY_KIB),
            time_cost: Some(MIN_ARGON2ID_TIME_COST),
            lanes: Some(MIN_ARGON2ID_LANES),
        },
    );

    // Act
    let r_lanes_zero = Argon2idParameterSet::try_new(lanes_zero);
    let r_lanes_high = Argon2idParameterSet::try_new(lanes_high);
    let r_below_lane = Argon2idParameterSet::try_new(below_lane_min);
    let r_mem_low = Argon2idParameterSet::try_new(mem_low);
    let r_mem_high = Argon2idParameterSet::try_new(mem_high);
    let r_time_low = Argon2idParameterSet::try_new(time_low);
    let r_time_high = Argon2idParameterSet::try_new(time_high);
    let r_product_high = settings.validate_argon2id_intake(product_high);
    let r_valid_intake = settings.validate_argon2id_intake(exact_min_product);

    // Assert
    assert_eq!(
        r_lanes_zero,
        Err(IdentityStageSettingsError::Argon2idLanesOutOfBounds {
            lanes: 0,
            min_lanes: MIN_ARGON2ID_LANES,
            max_lanes: MAX_ARGON2ID_LANES,
        })
    );
    assert_eq!(
        r_lanes_high,
        Err(IdentityStageSettingsError::Argon2idLanesOutOfBounds {
            lanes: 9,
            min_lanes: MIN_ARGON2ID_LANES,
            max_lanes: MAX_ARGON2ID_LANES,
        })
    );
    assert_eq!(
        r_below_lane,
        Err(IdentityStageSettingsError::Argon2idMemoryBelowLaneMinimum {
            memory_kib: 63,
            lanes: 8,
            min_required_kib: 64,
        })
    );
    assert_eq!(
        r_mem_low,
        Err(IdentityStageSettingsError::Argon2idMemoryOutOfBounds {
            memory_kib: MIN_ARGON2ID_MEMORY_KIB.saturating_sub(1),
            min_kib: MIN_ARGON2ID_MEMORY_KIB,
            max_kib: MAX_ARGON2ID_MEMORY_KIB,
        })
    );
    assert_eq!(
        r_mem_high,
        Err(IdentityStageSettingsError::Argon2idMemoryOutOfBounds {
            memory_kib: MAX_ARGON2ID_MEMORY_KIB.saturating_add(1),
            min_kib: MIN_ARGON2ID_MEMORY_KIB,
            max_kib: MAX_ARGON2ID_MEMORY_KIB,
        })
    );
    assert_eq!(
        r_time_low,
        Err(IdentityStageSettingsError::Argon2idTimeCostOutOfBounds {
            time_cost: 1,
            min_time: MIN_ARGON2ID_TIME_COST,
            max_time: MAX_ARGON2ID_TIME_COST,
        })
    );
    assert_eq!(
        r_time_high,
        Err(IdentityStageSettingsError::Argon2idTimeCostOutOfBounds {
            time_cost: 17,
            min_time: MIN_ARGON2ID_TIME_COST,
            max_time: MAX_ARGON2ID_TIME_COST,
        })
    );
    assert_eq!(
        r_product_high,
        Err(
            IdentityStageSettingsError::Argon2idMemoryTimeProductOutOfBounds {
                product_kib: 1_310_720,
                min_product_kib: MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
                max_product_kib: MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
            }
        )
    );
    assert!(r_valid_intake.is_ok());
    if let Ok(admitted) = r_valid_intake {
        assert_eq!(
            admitted.memory_time_product_kib(),
            MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB
        );
    }
} // argon2id_try_new_and_intake_enforce_ordered_hard_bounds
