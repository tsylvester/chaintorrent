//! Reusable `test-support` owned-object `Overrides` and `build_*` builders and persisted regression fixtures for [`super`].

use std::iter::repeat_n;

use identity_stage_port::declaration::{IdentitySubmissionMode, MIN_CUSTODY_ADAPTER_VERSION};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::interface::{
    Argon2idOverrideField, Argon2idParameterSet, Argon2idParameterSetConstructorParams,
    Argon2idPresetIdentifier, CustodyUpgradeVersionCheckParams, CustodyUpgradeVersionPolicy,
    DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS, DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS,
    DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS, DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION,
    DEFAULT_MIN_CUSTODY_ADAPTER_VERSION, DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    DEFAULT_QUORUM_AGREEMENT_THRESHOLD, DEFAULT_QUORUM_ENDPOINT_COUNT,
    DEFAULT_TAU_SOFT_FRESHNESS_SECONDS, IdentityStageSettings,
    IdentityStageSettingsConstructorParams, IdentityStageSettingsError, IdentityStageSettingsField,
    IdentityStageSettingsSchemaVersion, MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH, OverflowEnvelopeChunkPlan,
    RECOVER_ROOT_INLINE_ENVELOPE_CAP, STANDARD_64MIB_LANES, STANDARD_64MIB_MEMORY_KIB,
    STANDARD_64MIB_TIME_COST, SettingsRegressionCase,
};

const OVERSIZED_JSON_MIN_LEN: usize = MAX_SETTINGS_JSON_BYTES.saturating_add(1);

/// Optional field overrides for [`build_argon2id_parameter_set_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Argon2idParameterSetConstructorParamsOverrides {
    /// Optional replacement memory cost in KiB.
    pub memory_kib: Option<u32>,
    /// Optional replacement time cost iterations.
    pub time_cost: Option<u32>,
    /// Optional replacement parallelism lanes.
    pub lanes: Option<u32>,
}

/// Builds a valid [`Argon2idParameterSetConstructorParams`] defaulting to `Standard64MiB` (`65_536`, `3`, `4`).
#[must_use]
pub fn build_argon2id_parameter_set_constructor_params(
    overrides: Argon2idParameterSetConstructorParamsOverrides,
) -> Argon2idParameterSetConstructorParams {
    Argon2idParameterSetConstructorParams {
        memory_kib: overrides.memory_kib.unwrap_or(STANDARD_64MIB_MEMORY_KIB),
        time_cost: overrides.time_cost.unwrap_or(STANDARD_64MIB_TIME_COST),
        lanes: overrides.lanes.unwrap_or(STANDARD_64MIB_LANES),
    }
}

/// Optional field overrides for [`build_argon2id_parameter_set`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Argon2idParameterSetOverrides {
    /// Optional replacement memory cost in KiB.
    pub memory_kib: Option<u32>,
    /// Optional replacement time cost iterations.
    pub time_cost: Option<u32>,
    /// Optional replacement parallelism lanes.
    pub lanes: Option<u32>,
}

/// Builds a validated [`Argon2idParameterSet`] defaulting to `Standard64MiB` (`65_536`, `3`, `4`).
#[must_use]
pub fn build_argon2id_parameter_set(
    overrides: Argon2idParameterSetOverrides,
) -> Argon2idParameterSet {
    let params = build_argon2id_parameter_set_constructor_params(
        Argon2idParameterSetConstructorParamsOverrides {
            memory_kib: overrides.memory_kib,
            time_cost: overrides.time_cost,
            lanes: overrides.lanes,
        },
    );
    match Argon2idParameterSet::try_new(params) {
        Ok(validated) => validated,
        Err(_) => Argon2idParameterSet::from_preset(Argon2idPresetIdentifier::Standard64MiB),
    }
}

/// Optional field overrides for [`build_identity_stage_settings_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageSettingsConstructorParamsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<IdentityStageSettingsSchemaVersion>,
    /// Optional replacement `Argon2id` preset.
    pub argon2id_preset: Option<Argon2idPresetIdentifier>,
    /// Optional replacement validated `Argon2id` parameter set.
    pub argon2id_params: Option<Argon2idParameterSet>,
    /// Optional replacement `τ_soft` freshness seconds.
    pub tau_soft_freshness_seconds: Option<u32>,
    /// Optional replacement quorum endpoint count.
    pub quorum_endpoint_count: Option<u16>,
    /// Optional replacement quorum agreement threshold.
    pub quorum_agreement_threshold: Option<u16>,
    /// Optional replacement overflow envelope chunk size.
    pub overflow_envelope_chunk_size: Option<u16>,
    /// Optional replacement maximum overflow envelope chunks.
    pub max_overflow_envelope_chunks: Option<u16>,
    /// Optional replacement maximum revocation-view age in seconds.
    pub max_revocation_view_age_seconds: Option<u32>,
    /// Optional replacement minimum revocation tier.
    pub minimum_revocation_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement custody upgrade policy.
    pub custody_upgrade_policy: Option<CustodyUpgradeVersionPolicy>,
    /// Optional replacement minimum custody adapter version.
    pub min_custody_adapter_version: Option<u32>,
    /// Optional replacement maximum target custody adapter version.
    pub max_target_custody_adapter_version: Option<u32>,
    /// Optional replacement default checkpoint lease TTL in seconds.
    pub default_checkpoint_lease_ttl_seconds: Option<u32>,
    /// Optional replacement default submission mode.
    pub default_submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`IdentityStageSettingsConstructorParams`] defaulting to canonical [`IdentityStageSettings::defaults`] values.
#[must_use]
pub fn build_identity_stage_settings_constructor_params(
    overrides: IdentityStageSettingsConstructorParamsOverrides,
) -> IdentityStageSettingsConstructorParams {
    let preset = overrides
        .argon2id_preset
        .unwrap_or(Argon2idPresetIdentifier::Standard64MiB);
    IdentityStageSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(IdentityStageSettingsSchemaVersion::V1),
        argon2id_preset: preset,
        argon2id_params: overrides
            .argon2id_params
            .unwrap_or_else(|| preset.parameter_set()),
        tau_soft_freshness_seconds: overrides
            .tau_soft_freshness_seconds
            .unwrap_or(DEFAULT_TAU_SOFT_FRESHNESS_SECONDS),
        quorum_endpoint_count: overrides
            .quorum_endpoint_count
            .unwrap_or(DEFAULT_QUORUM_ENDPOINT_COUNT),
        quorum_agreement_threshold: overrides
            .quorum_agreement_threshold
            .unwrap_or(DEFAULT_QUORUM_AGREEMENT_THRESHOLD),
        overflow_envelope_chunk_size: overrides
            .overflow_envelope_chunk_size
            .unwrap_or(DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE),
        max_overflow_envelope_chunks: overrides
            .max_overflow_envelope_chunks
            .unwrap_or(DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS),
        max_revocation_view_age_seconds: overrides
            .max_revocation_view_age_seconds
            .unwrap_or(DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS),
        minimum_revocation_tier: overrides
            .minimum_revocation_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        custody_upgrade_policy: overrides
            .custody_upgrade_policy
            .unwrap_or(CustodyUpgradeVersionPolicy::StrictNextVersion),
        min_custody_adapter_version: overrides
            .min_custody_adapter_version
            .unwrap_or(DEFAULT_MIN_CUSTODY_ADAPTER_VERSION),
        max_target_custody_adapter_version: overrides
            .max_target_custody_adapter_version
            .unwrap_or(DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION),
        default_checkpoint_lease_ttl_seconds: overrides
            .default_checkpoint_lease_ttl_seconds
            .unwrap_or(DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS),
        default_submission_mode: overrides
            .default_submission_mode
            .unwrap_or(IdentitySubmissionMode::PaymasterSponsored),
    }
}

/// Optional field overrides for [`build_identity_stage_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageSettingsOverrides {
    /// Optional replacement constructor parameters overrides.
    pub params: IdentityStageSettingsConstructorParamsOverrides,
}

/// Builds a validated [`IdentityStageSettings`] defaulting to [`IdentityStageSettings::defaults`].
#[must_use]
pub fn build_identity_stage_settings(
    overrides: IdentityStageSettingsOverrides,
) -> IdentityStageSettings {
    let params = build_identity_stage_settings_constructor_params(overrides.params);
    match IdentityStageSettings::try_new(params) {
        Ok(settings) => settings,
        Err(_) => IdentityStageSettings::defaults(),
    }
}

/// Optional field overrides for [`build_custody_upgrade_version_check_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyUpgradeVersionCheckParamsOverrides {
    /// Optional replacement previous adapter version.
    pub previous_version: Option<u32>,
    /// Optional replacement target adapter version.
    pub target_version: Option<u32>,
}

/// Builds a valid [`CustodyUpgradeVersionCheckParams`] defaulting to `(1, 2)`.
#[must_use]
pub fn build_custody_upgrade_version_check_params(
    overrides: CustodyUpgradeVersionCheckParamsOverrides,
) -> CustodyUpgradeVersionCheckParams {
    CustodyUpgradeVersionCheckParams {
        previous_version: overrides
            .previous_version
            .unwrap_or(MIN_CUSTODY_ADAPTER_VERSION),
        target_version: overrides
            .target_version
            .unwrap_or(MIN_CUSTODY_ADAPTER_VERSION.saturating_add(1)),
    }
}

/// Optional field overrides for [`build_overflow_envelope_chunk_plan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OverflowEnvelopeChunkPlanOverrides {
    /// Optional replacement inline envelope count.
    pub inline_count: Option<u16>,
    /// Optional replacement overflow envelope count.
    pub overflow_count: Option<usize>,
    /// Optional replacement chunk size.
    pub chunk_size: Option<u16>,
    /// Optional replacement chunk count.
    pub chunk_count: Option<u16>,
}

/// Builds a valid [`OverflowEnvelopeChunkPlan`] defaulting to a 256-inline + 64-overflow (1-chunk) plan.
#[must_use]
pub fn build_overflow_envelope_chunk_plan(
    overrides: OverflowEnvelopeChunkPlanOverrides,
) -> OverflowEnvelopeChunkPlan {
    OverflowEnvelopeChunkPlan {
        inline_count: overrides
            .inline_count
            .unwrap_or(RECOVER_ROOT_INLINE_ENVELOPE_CAP),
        overflow_count: overrides
            .overflow_count
            .unwrap_or(usize::from(DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE)),
        chunk_size: overrides
            .chunk_size
            .unwrap_or(DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE),
        chunk_count: overrides.chunk_count.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsRegressionCaseOverrides {
    /// Optional replacement regression case label.
    pub case_name: Option<String>,
    /// Optional replacement untrusted raw JSON byte input.
    pub raw_json_bytes: Option<Vec<u8>>,
    /// Optional replacement expected refusal error.
    pub expected_error: Option<IdentityStageSettingsError>,
}

/// Builds a valid [`SettingsRegressionCase`] defaulting to a duplicate-key refusal fixture.
#[must_use]
pub fn build_settings_regression_case(
    overrides: SettingsRegressionCaseOverrides,
) -> SettingsRegressionCase {
    SettingsRegressionCase {
        case_name: overrides
            .case_name
            .unwrap_or_else(|| "duplicate_schema_version_key".to_owned()),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| br#"{"schema_version":"v1","schema_version":"v1"}"#.to_vec()),
        expected_error: overrides.expected_error.unwrap_or_else(|| {
            IdentityStageSettingsError::DuplicateJsonKey {
                key: IdentityStageSettingsField::SchemaVersion.name().to_owned(),
            }
        }),
    }
}

/// Persisted deterministic regression fixtures replayed by unit tests and fuzz startup (`XA-01`).
#[must_use]
pub fn persisted_settings_regression_cases() -> Vec<SettingsRegressionCase> {
    let deep_nesting: Vec<u8> = repeat_n(b'[', 5).chain(repeat_n(b']', 5)).collect();
    let oversized_spaces: Vec<u8> = repeat_n(b' ', OVERSIZED_JSON_MIN_LEN).collect();
    vec![
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("oversized_raw_json_one_byte_over_ceiling".to_owned()),
            raw_json_bytes: Some(oversized_spaces),
            expected_error: Some(IdentityStageSettingsError::JsonBytesExceedMaximum {
                actual_bytes: OVERSIZED_JSON_MIN_LEN,
                max_bytes: MAX_SETTINGS_JSON_BYTES,
            }),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("invalid_utf8_prefix".to_owned()),
            raw_json_bytes: Some(vec![0xFF_u8, 0xFE_u8, b'{', b'}']),
            expected_error: Some(IdentityStageSettingsError::InvalidUtf8Json),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("deep_json_nesting_depth_five".to_owned()),
            raw_json_bytes: Some(deep_nesting),
            expected_error: Some(IdentityStageSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            }),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides::default()),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("duplicate_escaped_unicode_key".to_owned()),
            raw_json_bytes: Some(
                br#"{"schema_version":"v1","\u0073chema_version":"v1"}"#.to_vec(),
            ),
            expected_error: Some(IdentityStageSettingsError::DuplicateJsonKey {
                key: IdentityStageSettingsField::SchemaVersion.name().to_owned(),
            }),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("argon2id_memory_below_lane_minimum".to_owned()),
            raw_json_bytes: Some(
                br#"{"schema_version":"v1","argon2id_override":{"memory_kib":31,"time_cost":4,"lanes":4}}"#
                    .to_vec(),
            ),
            expected_error: Some(IdentityStageSettingsError::Argon2idMemoryBelowLaneMinimum {
                memory_kib: 31,
                lanes: 4,
                min_required_kib: 32,
            }),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("argon2id_work_factor_product_exceeds_max".to_owned()),
            raw_json_bytes: Some(
                br#"{"schema_version":"v1","argon2id_override":{"memory_kib":262144,"time_cost":5,"lanes":4}}"#
                    .to_vec(),
            ),
            expected_error: Some(
                IdentityStageSettingsError::Argon2idMemoryTimeProductOutOfBounds {
                    product_kib: 1_310_720,
                    min_product_kib: 38_912,
                    max_product_kib: MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
                },
            ),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("non_majority_quorum_two_of_four".to_owned()),
            raw_json_bytes: Some(
                br#"{"schema_version":"v1","quorum_endpoint_count":4,"quorum_agreement_threshold":2}"#
                    .to_vec(),
            ),
            expected_error: Some(
                IdentityStageSettingsError::QuorumAgreementThresholdInvalid {
                    threshold: 2,
                    endpoint_count: 4,
                },
            ),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            case_name: Some("missing_argon2id_override_lanes".to_owned()),
            raw_json_bytes: Some(
                br#"{"schema_version":"v1","argon2id_override":{"memory_kib":65536,"time_cost":3}}"#
                    .to_vec(),
            ),
            expected_error: Some(IdentityStageSettingsError::MissingRequiredArgon2idField {
                field: Argon2idOverrideField::Lanes,
            }),
        }),
    ]
}
