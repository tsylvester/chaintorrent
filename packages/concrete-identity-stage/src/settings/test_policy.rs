//! Unit tests for `IdentityStageSettings::defaults`, `try_new` operational bounds, custody-upgrade version checks, and overflow envelope chunking in [`super`].

use identity_stage_port::declaration::{
    IdentityStageIdentifier, IdentitySubmissionMode, MAX_REVOCATION_VIEW_AGE_SECONDS,
    MIN_CUSTODY_ADAPTER_VERSION,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::{
    Argon2idPresetIdentifier, CustodyUpgradeVersionCheckParamsOverrides,
    CustodyUpgradeVersionPolicy, DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS,
    DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS, DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS,
    DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION, DEFAULT_MIN_CUSTODY_ADAPTER_VERSION,
    DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE, DEFAULT_QUORUM_AGREEMENT_THRESHOLD,
    DEFAULT_QUORUM_ENDPOINT_COUNT, DEFAULT_TAU_SOFT_FRESHNESS_SECONDS, IdentityStageSettings,
    IdentityStageSettingsConstructorParamsOverrides, IdentityStageSettingsError,
    IdentityStageSettingsOverrides, IdentityStageSettingsSchemaVersion,
    MAX_CHECKPOINT_LEASE_TTL_SECONDS, MAX_CUSTODY_ADAPTER_VERSION,
    MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE, MAX_OVERFLOW_ENVELOPE_CHUNKS, MAX_QUORUM_ENDPOINT_COUNT,
    MAX_TAU_SOFT_FRESHNESS_SECONDS, MIN_CHECKPOINT_LEASE_TTL_SECONDS,
    MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE, MIN_OVERFLOW_ENVELOPE_CHUNKS, MIN_QUORUM_ENDPOINT_COUNT,
    MIN_REVOCATION_VIEW_AGE_SECONDS, MIN_TAU_SOFT_FRESHNESS_SECONDS,
    OverflowEnvelopeChunkPlanOverrides, RECOVER_ROOT_INLINE_ENVELOPE_CAP,
    build_custody_upgrade_version_check_params, build_identity_stage_settings,
    build_identity_stage_settings_constructor_params, build_overflow_envelope_chunk_plan,
};

/// Covers: XA-01, IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, XA-06, X33, BRANCH-SETTINGS-DEFAULTS-AND-ACCESSORS, BRANCH-SETTINGS-TRY-NEW-VALID
/// Contract: IdentityStageSettings::defaults returns the canonical validated configuration and try_new admits boundary-extreme valid parameters.
/// Arrange: defaults() and a boundary-extreme IdentityStageSettingsConstructorParams.
/// Act: query all 16 accessors on defaults() and construct extreme settings via try_new.
/// Assert: every default accessor matches its declared constant and try_new returns Ok with exact accessor values.
#[test]
fn settings_defaults_and_try_new_accessors_match_contract() {
    // Arrange
    let defaults = IdentityStageSettings::defaults();
    let extreme_params = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            argon2id_preset: Some(Argon2idPresetIdentifier::HighAssurance256MiB),
            tau_soft_freshness_seconds: Some(MAX_TAU_SOFT_FRESHNESS_SECONDS),
            quorum_endpoint_count: Some(MAX_QUORUM_ENDPOINT_COUNT),
            quorum_agreement_threshold: Some(8),
            overflow_envelope_chunk_size: Some(MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE),
            max_overflow_envelope_chunks: Some(MAX_OVERFLOW_ENVELOPE_CHUNKS),
            max_revocation_view_age_seconds: Some(MAX_REVOCATION_VIEW_AGE_SECONDS),
            minimum_revocation_tier: Some(SettlementTierIdentifier::Settled),
            custody_upgrade_policy: Some(CustodyUpgradeVersionPolicy::AnyStrictlyAdvancing),
            min_custody_adapter_version: Some(10),
            max_target_custody_adapter_version: Some(MAX_CUSTODY_ADAPTER_VERSION),
            default_checkpoint_lease_ttl_seconds: Some(MAX_CHECKPOINT_LEASE_TTL_SECONDS),
            default_submission_mode: Some(IdentitySubmissionMode::SelfFunded),
            ..Default::default()
        },
    );

    // Act
    let extreme_res = IdentityStageSettings::try_new(extreme_params);

    // Assert
    assert_eq!(
        defaults.schema_version(),
        IdentityStageSettingsSchemaVersion::V1
    );
    assert_eq!(
        defaults.member_identifier(),
        IdentityStageIdentifier::AccountLifecycle
    );
    assert_eq!(
        defaults.argon2id_preset(),
        Argon2idPresetIdentifier::Standard64MiB
    );
    assert_eq!(
        defaults.argon2id_params(),
        Argon2idPresetIdentifier::Standard64MiB.parameter_set()
    );
    assert_eq!(
        defaults.tau_soft_freshness_seconds(),
        DEFAULT_TAU_SOFT_FRESHNESS_SECONDS
    );
    assert_eq!(
        defaults.quorum_endpoint_count(),
        DEFAULT_QUORUM_ENDPOINT_COUNT
    );
    assert_eq!(
        defaults.quorum_agreement_threshold(),
        DEFAULT_QUORUM_AGREEMENT_THRESHOLD
    );
    assert_eq!(
        defaults.overflow_envelope_chunk_size(),
        DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE
    );
    assert_eq!(
        defaults.max_overflow_envelope_chunks(),
        DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS
    );
    assert_eq!(
        defaults.max_revocation_view_age_seconds(),
        DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS
    );
    assert_eq!(
        defaults.minimum_revocation_tier(),
        SettlementTierIdentifier::Soft
    );
    assert_eq!(
        defaults.custody_upgrade_policy(),
        CustodyUpgradeVersionPolicy::StrictNextVersion
    );
    assert_eq!(
        defaults.min_custody_adapter_version(),
        DEFAULT_MIN_CUSTODY_ADAPTER_VERSION
    );
    assert_eq!(
        defaults.max_target_custody_adapter_version(),
        DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION
    );
    assert_eq!(
        defaults.default_checkpoint_lease_ttl_seconds(),
        DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS
    );
    assert_eq!(
        defaults.default_submission_mode(),
        IdentitySubmissionMode::PaymasterSponsored
    );
    assert!(extreme_res.is_ok());
    if let Ok(extreme) = extreme_res {
        assert_eq!(extreme.quorum_endpoint_count(), MAX_QUORUM_ENDPOINT_COUNT);
        assert_eq!(extreme.quorum_agreement_threshold(), 8);
        assert_eq!(
            extreme.minimum_revocation_tier(),
            SettlementTierIdentifier::Settled
        );
        assert_eq!(
            extreme.custody_upgrade_policy(),
            CustodyUpgradeVersionPolicy::AnyStrictlyAdvancing
        );
        assert_eq!(
            extreme.default_submission_mode(),
            IdentitySubmissionMode::SelfFunded
        );
    }
} // settings_defaults_and_try_new_accessors_match_contract

/// Covers: XA-06, IW-05, EC-04, IW-02, XA-01, BRANCH-SETTINGS-TAU-SOFT-OUT-OF-BOUNDS, BRANCH-SETTINGS-QUORUM-ENDPOINTS-OUT-OF-BOUNDS, BRANCH-SETTINGS-QUORUM-THRESHOLD-INVALID, BRANCH-SETTINGS-OVERFLOW-CHUNK-SIZE-OUT-OF-BOUNDS, BRANCH-SETTINGS-MAX-OVERFLOW-CHUNKS-OUT-OF-BOUNDS, BRANCH-SETTINGS-REVOCATION-AGE-OUT-OF-BOUNDS, BRANCH-SETTINGS-LEASE-TTL-OUT-OF-BOUNDS, BRANCH-SETTINGS-CUSTODY-VERSION-BOUNDS-INVALID
/// Contract: IdentityStageSettings::try_new refuses every out-of-bounds operational parameter with its exact typed error variant.
/// Arrange: constructor params violating each operational bound across tau_soft, quorum endpoints/threshold, overflow chunk size/count, revocation age, lease TTL, and custody adapter version window.
/// Act: invoke IdentityStageSettings::try_new on each invalid parameter set.
/// Assert: every call returns the exact expected IdentityStageSettingsError variant and payload.
#[test]
fn settings_try_new_refuses_every_operational_bound_violation() {
    // Arrange
    let bad_tau = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            tau_soft_freshness_seconds: Some(0),
            ..Default::default()
        },
    );
    let bad_endpoints = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            quorum_endpoint_count: Some(2),
            ..Default::default()
        },
    );
    let non_majority = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            quorum_endpoint_count: Some(4),
            quorum_agreement_threshold: Some(2),
            ..Default::default()
        },
    );
    let threshold_above_count = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            quorum_endpoint_count: Some(3),
            quorum_agreement_threshold: Some(4),
            ..Default::default()
        },
    );
    let bad_chunk_size = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            overflow_envelope_chunk_size: Some(0),
            ..Default::default()
        },
    );
    let bad_max_chunks = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            max_overflow_envelope_chunks: Some(MAX_OVERFLOW_ENVELOPE_CHUNKS.saturating_add(1)),
            ..Default::default()
        },
    );
    let bad_rev_age = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            max_revocation_view_age_seconds: Some(
                MAX_REVOCATION_VIEW_AGE_SECONDS.saturating_add(1),
            ),
            ..Default::default()
        },
    );
    let bad_lease_ttl = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            default_checkpoint_lease_ttl_seconds: Some(
                MIN_CHECKPOINT_LEASE_TTL_SECONDS.saturating_sub(1),
            ),
            ..Default::default()
        },
    );
    let bad_custody_bounds = build_identity_stage_settings_constructor_params(
        IdentityStageSettingsConstructorParamsOverrides {
            min_custody_adapter_version: Some(5),
            max_target_custody_adapter_version: Some(5),
            ..Default::default()
        },
    );

    // Act
    let r_tau = IdentityStageSettings::try_new(bad_tau);
    let r_endpoints = IdentityStageSettings::try_new(bad_endpoints);
    let r_non_majority = IdentityStageSettings::try_new(non_majority);
    let r_threshold_above = IdentityStageSettings::try_new(threshold_above_count);
    let r_chunk_size = IdentityStageSettings::try_new(bad_chunk_size);
    let r_max_chunks = IdentityStageSettings::try_new(bad_max_chunks);
    let r_rev_age = IdentityStageSettings::try_new(bad_rev_age);
    let r_lease_ttl = IdentityStageSettings::try_new(bad_lease_ttl);
    let r_custody_bounds = IdentityStageSettings::try_new(bad_custody_bounds);

    // Assert
    assert_eq!(
        r_tau,
        Err(IdentityStageSettingsError::TauSoftFreshnessOutOfBounds {
            seconds: 0,
            min_seconds: MIN_TAU_SOFT_FRESHNESS_SECONDS,
            max_seconds: MAX_TAU_SOFT_FRESHNESS_SECONDS,
        })
    );
    assert_eq!(
        r_endpoints,
        Err(IdentityStageSettingsError::QuorumEndpointCountOutOfBounds {
            count: 2,
            min_count: MIN_QUORUM_ENDPOINT_COUNT,
            max_count: MAX_QUORUM_ENDPOINT_COUNT,
        })
    );
    assert_eq!(
        r_non_majority,
        Err(
            IdentityStageSettingsError::QuorumAgreementThresholdInvalid {
                threshold: 2,
                endpoint_count: 4,
            }
        )
    );
    assert_eq!(
        r_threshold_above,
        Err(
            IdentityStageSettingsError::QuorumAgreementThresholdInvalid {
                threshold: 4,
                endpoint_count: 3,
            }
        )
    );
    assert_eq!(
        r_chunk_size,
        Err(IdentityStageSettingsError::OverflowChunkSizeOutOfBounds {
            chunk_size: 0,
            min_size: MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE,
            max_size: MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE,
        })
    );
    assert_eq!(
        r_max_chunks,
        Err(IdentityStageSettingsError::MaxOverflowChunksOutOfBounds {
            requested_chunks: 65,
            min_chunks: MIN_OVERFLOW_ENVELOPE_CHUNKS,
            max_chunks: MAX_OVERFLOW_ENVELOPE_CHUNKS,
        })
    );
    assert_eq!(
        r_rev_age,
        Err(IdentityStageSettingsError::RevocationViewAgeOutOfBounds {
            seconds: MAX_REVOCATION_VIEW_AGE_SECONDS.saturating_add(1),
            min_seconds: MIN_REVOCATION_VIEW_AGE_SECONDS,
            max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
        })
    );
    assert_eq!(
        r_lease_ttl,
        Err(IdentityStageSettingsError::CheckpointLeaseTtlOutOfBounds {
            seconds: 4,
            min_seconds: MIN_CHECKPOINT_LEASE_TTL_SECONDS,
            max_seconds: MAX_CHECKPOINT_LEASE_TTL_SECONDS,
        })
    );
    assert_eq!(
        r_custody_bounds,
        Err(
            IdentityStageSettingsError::CustodyAdapterVersionBoundsInvalid {
                min_version: 5,
                max_target_version: 5,
                floor_version: MIN_CUSTODY_ADAPTER_VERSION,
                ceiling_version: MAX_CUSTODY_ADAPTER_VERSION,
            }
        )
    );
} // settings_try_new_refuses_every_operational_bound_violation

/// Covers: IW-02, IW-04, BRANCH-UPGRADE-VERSION-BELOW-MIN, BRANCH-UPGRADE-VERSION-NON-ADVANCING-OR-ABOVE-MAX, BRANCH-UPGRADE-VERSION-STRICT-NEXT-VIOLATED, BRANCH-UPGRADE-VERSION-ADMITTED
/// Contract: validate_custody_upgrade_versions enforces min floor, strictly advancing target within max ceiling, and StrictNextVersion vs AnyStrictlyAdvancing.
/// Arrange: StrictNextVersion settings with window [2, 10] and AnyStrictlyAdvancing settings with window [2, 10].
/// Act: evaluate below-min, downgrade, equal, above-max, multi-step skip, and valid transitions on both policies.
/// Assert: below-min, non-advancing, above-max, and StrictNextVersion skip return CustodyUpgradeVersionRefused; valid transitions return Ok(()).
#[test]
fn validate_custody_upgrade_versions_enforces_window_and_policy() {
    // Arrange
    let strict = build_identity_stage_settings(IdentityStageSettingsOverrides {
        params: IdentityStageSettingsConstructorParamsOverrides {
            custody_upgrade_policy: Some(CustodyUpgradeVersionPolicy::StrictNextVersion),
            min_custody_adapter_version: Some(2),
            max_target_custody_adapter_version: Some(10),
            ..Default::default()
        },
    });
    let advancing = build_identity_stage_settings(IdentityStageSettingsOverrides {
        params: IdentityStageSettingsConstructorParamsOverrides {
            custody_upgrade_policy: Some(CustodyUpgradeVersionPolicy::AnyStrictlyAdvancing),
            min_custody_adapter_version: Some(2),
            max_target_custody_adapter_version: Some(10),
            ..Default::default()
        },
    });

    // Act
    let below_min = strict.validate_custody_upgrade_versions(
        build_custody_upgrade_version_check_params(CustodyUpgradeVersionCheckParamsOverrides {
            previous_version: Some(1),
            target_version: Some(2),
        }),
    );
    let downgrade = strict.validate_custody_upgrade_versions(
        build_custody_upgrade_version_check_params(CustodyUpgradeVersionCheckParamsOverrides {
            previous_version: Some(5),
            target_version: Some(4),
        }),
    );
    let equal = strict.validate_custody_upgrade_versions(
        build_custody_upgrade_version_check_params(CustodyUpgradeVersionCheckParamsOverrides {
            previous_version: Some(5),
            target_version: Some(5),
        }),
    );
    let above_max = strict.validate_custody_upgrade_versions(
        build_custody_upgrade_version_check_params(CustodyUpgradeVersionCheckParamsOverrides {
            previous_version: Some(10),
            target_version: Some(11),
        }),
    );
    let strict_skip = strict.validate_custody_upgrade_versions(
        build_custody_upgrade_version_check_params(CustodyUpgradeVersionCheckParamsOverrides {
            previous_version: Some(2),
            target_version: Some(5),
        }),
    );
    let strict_ok = strict.validate_custody_upgrade_versions(
        build_custody_upgrade_version_check_params(CustodyUpgradeVersionCheckParamsOverrides {
            previous_version: Some(2),
            target_version: Some(3),
        }),
    );
    let advancing_skip_ok = advancing.validate_custody_upgrade_versions(
        build_custody_upgrade_version_check_params(CustodyUpgradeVersionCheckParamsOverrides {
            previous_version: Some(2),
            target_version: Some(10),
        }),
    );

    // Assert
    assert_eq!(
        below_min,
        Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused {
            policy: CustodyUpgradeVersionPolicy::StrictNextVersion,
            previous_version: 1,
            target_version: 2,
            min_version: 2,
            max_target_version: 10,
        })
    );
    assert_eq!(
        downgrade,
        Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused {
            policy: CustodyUpgradeVersionPolicy::StrictNextVersion,
            previous_version: 5,
            target_version: 4,
            min_version: 2,
            max_target_version: 10,
        })
    );
    assert_eq!(
        equal,
        Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused {
            policy: CustodyUpgradeVersionPolicy::StrictNextVersion,
            previous_version: 5,
            target_version: 5,
            min_version: 2,
            max_target_version: 10,
        })
    );
    assert_eq!(
        above_max,
        Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused {
            policy: CustodyUpgradeVersionPolicy::StrictNextVersion,
            previous_version: 10,
            target_version: 11,
            min_version: 2,
            max_target_version: 10,
        })
    );
    assert_eq!(
        strict_skip,
        Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused {
            policy: CustodyUpgradeVersionPolicy::StrictNextVersion,
            previous_version: 2,
            target_version: 5,
            min_version: 2,
            max_target_version: 10,
        })
    );
    assert_eq!(strict_ok, Ok(()));
    assert_eq!(advancing_skip_ok, Ok(()));
} // validate_custody_upgrade_versions_enforces_window_and_policy

/// Covers: IW-05, XA-01, BRANCH-OVERFLOW-PLAN-INLINE-ONLY, BRANCH-OVERFLOW-PLAN-EXCEEDS-CAPACITY, BRANCH-OVERFLOW-PLAN-CHUNKED
/// Contract: plan_overflow_envelope_chunks fits <= 256 envelopes inline, partitions > 256 into bounded chunks via div_ceil, and refuses counts exceeding max_overflow_capacity.
/// Arrange: default IdentityStageSettings (chunk_size = 64, max_chunks = 16, max_overflow_capacity = 1024).
/// Act: plan for 0, 256, 257, 320, 1280, and 1281 total envelopes.
/// Assert: exact OverflowEnvelopeChunkPlan for inline/chunked counts and OverflowEnvelopeCountExceedsCapacity for 1281.
#[test]
fn plan_overflow_envelope_chunks_partitions_inline_chunked_and_refuses_overflow() {
    // Arrange
    let settings = IdentityStageSettings::defaults();

    // Act
    let zero_plan = settings.plan_overflow_envelope_chunks(0);
    let exact_inline = settings.plan_overflow_envelope_chunks(256);
    let one_overflow = settings.plan_overflow_envelope_chunks(257);
    let exact_one_chunk = settings.plan_overflow_envelope_chunks(320);
    let exact_max_cap = settings.plan_overflow_envelope_chunks(1_280);
    let over_cap = settings.plan_overflow_envelope_chunks(1_281);

    // Assert
    assert_eq!(
        zero_plan,
        Ok(build_overflow_envelope_chunk_plan(
            OverflowEnvelopeChunkPlanOverrides {
                inline_count: Some(0),
                overflow_count: Some(0),
                chunk_size: Some(64),
                chunk_count: Some(0),
            }
        ))
    );
    assert_eq!(
        exact_inline,
        Ok(build_overflow_envelope_chunk_plan(
            OverflowEnvelopeChunkPlanOverrides {
                inline_count: Some(RECOVER_ROOT_INLINE_ENVELOPE_CAP),
                overflow_count: Some(0),
                chunk_size: Some(64),
                chunk_count: Some(0),
            }
        ))
    );
    assert_eq!(
        one_overflow,
        Ok(build_overflow_envelope_chunk_plan(
            OverflowEnvelopeChunkPlanOverrides {
                inline_count: Some(RECOVER_ROOT_INLINE_ENVELOPE_CAP),
                overflow_count: Some(1),
                chunk_size: Some(64),
                chunk_count: Some(1),
            }
        ))
    );
    assert_eq!(
        exact_one_chunk,
        Ok(build_overflow_envelope_chunk_plan(
            OverflowEnvelopeChunkPlanOverrides {
                inline_count: Some(RECOVER_ROOT_INLINE_ENVELOPE_CAP),
                overflow_count: Some(64),
                chunk_size: Some(64),
                chunk_count: Some(1),
            }
        ))
    );
    assert_eq!(
        exact_max_cap,
        Ok(build_overflow_envelope_chunk_plan(
            OverflowEnvelopeChunkPlanOverrides {
                inline_count: Some(RECOVER_ROOT_INLINE_ENVELOPE_CAP),
                overflow_count: Some(1_024),
                chunk_size: Some(64),
                chunk_count: Some(16),
            }
        ))
    );
    assert_eq!(
        over_cap,
        Err(
            IdentityStageSettingsError::OverflowEnvelopeCountExceedsCapacity {
                overflow_count: 1_025,
                max_overflow_capacity: 1_024,
            }
        )
    );
} // plan_overflow_envelope_chunks_partitions_inline_chunked_and_refuses_overflow
