//! Validated `Argon2idParameterSet` and `IdentityStageSettings` constructors, accessors, and policy evaluation helpers for [`super`].

use identity_stage_port::declaration::{
    IdentityStageIdentifier, IdentitySubmissionMode, MAX_REVOCATION_VIEW_AGE_SECONDS,
    MIN_CUSTODY_ADAPTER_VERSION,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::interface::{
    ARGON2ID_MIN_MEMORY_PER_LANE_KIB, Argon2idParameterSet, Argon2idParameterSetConstructorParams,
    Argon2idParameterSetReturn, Argon2idPresetIdentifier, CustodyUpgradeVersionCheckParams,
    CustodyUpgradeVersionCheckReturn, CustodyUpgradeVersionPolicy,
    DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS, DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS,
    DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS, DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION,
    DEFAULT_MIN_CUSTODY_ADAPTER_VERSION, DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    DEFAULT_QUORUM_AGREEMENT_THRESHOLD, DEFAULT_QUORUM_ENDPOINT_COUNT,
    DEFAULT_TAU_SOFT_FRESHNESS_SECONDS, IdentityStageSettings,
    IdentityStageSettingsConstructorParams, IdentityStageSettingsError,
    IdentityStageSettingsReturn, IdentityStageSettingsSchemaVersion, MAX_ARGON2ID_LANES,
    MAX_ARGON2ID_MEMORY_KIB, MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB, MAX_ARGON2ID_TIME_COST,
    MAX_CHECKPOINT_LEASE_TTL_SECONDS, MAX_CUSTODY_ADAPTER_VERSION,
    MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE, MAX_OVERFLOW_ENVELOPE_CHUNKS, MAX_QUORUM_ENDPOINT_COUNT,
    MAX_TAU_SOFT_FRESHNESS_SECONDS, MIN_ARGON2ID_LANES, MIN_ARGON2ID_MEMORY_KIB,
    MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB, MIN_ARGON2ID_TIME_COST, MIN_CHECKPOINT_LEASE_TTL_SECONDS,
    MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE, MIN_OVERFLOW_ENVELOPE_CHUNKS, MIN_QUORUM_AGREEMENT_THRESHOLD,
    MIN_QUORUM_ENDPOINT_COUNT, MIN_REVOCATION_VIEW_AGE_SECONDS, MIN_TAU_SOFT_FRESHNESS_SECONDS,
    OverflowEnvelopeChunkPlan, OverflowEnvelopeChunkPlanReturn, RECOVER_ROOT_INLINE_ENVELOPE_CAP,
};
use super::json_intake;

const fn u32_to_u64(value: u32) -> u64 {
    let [b0, b1, b2, b3] = value.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, 0, 0, 0, 0])
}

impl Argon2idParameterSet {
    /// Constructs a validated [`Argon2idParameterSet`] directly from a closed [`Argon2idPresetIdentifier`].
    #[must_use]
    pub const fn from_preset(preset: Argon2idPresetIdentifier) -> Self {
        preset.parameter_set()
    }

    /// Validates an untrusted `Argon2id` parameter triple in strict order: `lanes` -> `m < 8 * p` -> `memory_kib` -> `time_cost` -> `product_kib`.
    pub fn try_new(params: Argon2idParameterSetConstructorParams) -> Argon2idParameterSetReturn {
        if params.lanes < MIN_ARGON2ID_LANES || params.lanes > MAX_ARGON2ID_LANES {
            return Err(IdentityStageSettingsError::Argon2idLanesOutOfBounds {
                lanes: params.lanes,
                min_lanes: MIN_ARGON2ID_LANES,
                max_lanes: MAX_ARGON2ID_LANES,
            });
        }
        let Some(min_required_kib) = params.lanes.checked_mul(ARGON2ID_MIN_MEMORY_PER_LANE_KIB)
        else {
            return Err(IdentityStageSettingsError::Argon2idMemoryBelowLaneMinimum {
                memory_kib: params.memory_kib,
                lanes: params.lanes,
                min_required_kib: u32::MAX,
            });
        };
        if params.memory_kib < min_required_kib {
            return Err(IdentityStageSettingsError::Argon2idMemoryBelowLaneMinimum {
                memory_kib: params.memory_kib,
                lanes: params.lanes,
                min_required_kib,
            });
        }
        if params.memory_kib < MIN_ARGON2ID_MEMORY_KIB
            || params.memory_kib > MAX_ARGON2ID_MEMORY_KIB
        {
            return Err(IdentityStageSettingsError::Argon2idMemoryOutOfBounds {
                memory_kib: params.memory_kib,
                min_kib: MIN_ARGON2ID_MEMORY_KIB,
                max_kib: MAX_ARGON2ID_MEMORY_KIB,
            });
        }
        if params.time_cost < MIN_ARGON2ID_TIME_COST || params.time_cost > MAX_ARGON2ID_TIME_COST {
            return Err(IdentityStageSettingsError::Argon2idTimeCostOutOfBounds {
                time_cost: params.time_cost,
                min_time: MIN_ARGON2ID_TIME_COST,
                max_time: MAX_ARGON2ID_TIME_COST,
            });
        }
        let Some(product_kib) =
            u64::from(params.memory_kib).checked_mul(u64::from(params.time_cost))
        else {
            return Err(
                IdentityStageSettingsError::Argon2idMemoryTimeProductOutOfBounds {
                    product_kib: u64::MAX,
                    min_product_kib: MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
                    max_product_kib: MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
                },
            );
        };
        if !(MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB..=MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB)
            .contains(&product_kib)
        {
            return Err(
                IdentityStageSettingsError::Argon2idMemoryTimeProductOutOfBounds {
                    product_kib,
                    min_product_kib: MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
                    max_product_kib: MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB,
                },
            );
        }
        Ok(Self {
            memory_kib: params.memory_kib,
            time_cost: params.time_cost,
            lanes: params.lanes,
        })
    }

    /// Validated `Argon2id` memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    /// Validated `Argon2id` time cost iterations.
    #[must_use]
    pub const fn time_cost(self) -> u32 {
        self.time_cost
    }

    /// Validated `Argon2id` parallelism lanes.
    #[must_use]
    pub const fn lanes(self) -> u32 {
        self.lanes
    }

    /// Exact `u64` work-factor product `memory_kib * time_cost` in KiB.
    #[must_use]
    pub const fn memory_time_product_kib(self) -> u64 {
        u32_to_u64(self.memory_kib).saturating_mul(u32_to_u64(self.time_cost))
    }
}

impl IdentityStageSettings {
    /// Returns the canonical validated default settings for `IdentityStageIdentifier::AccountLifecycle`.
    #[must_use]
    pub const fn defaults() -> Self {
        Self {
            schema_version: IdentityStageSettingsSchemaVersion::V1,
            argon2id_preset: Argon2idPresetIdentifier::Standard64MiB,
            argon2id_params: Argon2idPresetIdentifier::Standard64MiB.parameter_set(),
            tau_soft_freshness_seconds: DEFAULT_TAU_SOFT_FRESHNESS_SECONDS,
            quorum_endpoint_count: DEFAULT_QUORUM_ENDPOINT_COUNT,
            quorum_agreement_threshold: DEFAULT_QUORUM_AGREEMENT_THRESHOLD,
            overflow_envelope_chunk_size: DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE,
            max_overflow_envelope_chunks: DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS,
            max_revocation_view_age_seconds: DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS,
            minimum_revocation_tier: SettlementTierIdentifier::Soft,
            custody_upgrade_policy: CustodyUpgradeVersionPolicy::StrictNextVersion,
            min_custody_adapter_version: DEFAULT_MIN_CUSTODY_ADAPTER_VERSION,
            max_target_custody_adapter_version: DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION,
            default_checkpoint_lease_ttl_seconds: DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS,
            default_submission_mode: IdentitySubmissionMode::PaymasterSponsored,
        }
    }

    /// Admits pre-typed configuration parameters and enforces every operational and cross-field bound.
    pub fn try_new(params: IdentityStageSettingsConstructorParams) -> IdentityStageSettingsReturn {
        if params.tau_soft_freshness_seconds < MIN_TAU_SOFT_FRESHNESS_SECONDS
            || params.tau_soft_freshness_seconds > MAX_TAU_SOFT_FRESHNESS_SECONDS
        {
            return Err(IdentityStageSettingsError::TauSoftFreshnessOutOfBounds {
                seconds: params.tau_soft_freshness_seconds,
                min_seconds: MIN_TAU_SOFT_FRESHNESS_SECONDS,
                max_seconds: MAX_TAU_SOFT_FRESHNESS_SECONDS,
            });
        }
        if params.quorum_endpoint_count < MIN_QUORUM_ENDPOINT_COUNT
            || params.quorum_endpoint_count > MAX_QUORUM_ENDPOINT_COUNT
        {
            return Err(IdentityStageSettingsError::QuorumEndpointCountOutOfBounds {
                count: params.quorum_endpoint_count,
                min_count: MIN_QUORUM_ENDPOINT_COUNT,
                max_count: MAX_QUORUM_ENDPOINT_COUNT,
            });
        }
        if params.quorum_agreement_threshold < MIN_QUORUM_AGREEMENT_THRESHOLD
            || params.quorum_agreement_threshold > params.quorum_endpoint_count
            || params.quorum_agreement_threshold.checked_mul(2)
                <= Some(params.quorum_endpoint_count)
        {
            return Err(
                IdentityStageSettingsError::QuorumAgreementThresholdInvalid {
                    threshold: params.quorum_agreement_threshold,
                    endpoint_count: params.quorum_endpoint_count,
                },
            );
        }
        if params.overflow_envelope_chunk_size < MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE
            || params.overflow_envelope_chunk_size > MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE
        {
            return Err(IdentityStageSettingsError::OverflowChunkSizeOutOfBounds {
                chunk_size: params.overflow_envelope_chunk_size,
                min_size: MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE,
                max_size: MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE,
            });
        }
        if params.max_overflow_envelope_chunks < MIN_OVERFLOW_ENVELOPE_CHUNKS
            || params.max_overflow_envelope_chunks > MAX_OVERFLOW_ENVELOPE_CHUNKS
        {
            return Err(IdentityStageSettingsError::MaxOverflowChunksOutOfBounds {
                requested_chunks: params.max_overflow_envelope_chunks,
                min_chunks: MIN_OVERFLOW_ENVELOPE_CHUNKS,
                max_chunks: MAX_OVERFLOW_ENVELOPE_CHUNKS,
            });
        }
        if params.max_revocation_view_age_seconds < MIN_REVOCATION_VIEW_AGE_SECONDS
            || params.max_revocation_view_age_seconds > MAX_REVOCATION_VIEW_AGE_SECONDS
        {
            return Err(IdentityStageSettingsError::RevocationViewAgeOutOfBounds {
                seconds: params.max_revocation_view_age_seconds,
                min_seconds: MIN_REVOCATION_VIEW_AGE_SECONDS,
                max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
            });
        }
        if params.default_checkpoint_lease_ttl_seconds < MIN_CHECKPOINT_LEASE_TTL_SECONDS
            || params.default_checkpoint_lease_ttl_seconds > MAX_CHECKPOINT_LEASE_TTL_SECONDS
        {
            return Err(IdentityStageSettingsError::CheckpointLeaseTtlOutOfBounds {
                seconds: params.default_checkpoint_lease_ttl_seconds,
                min_seconds: MIN_CHECKPOINT_LEASE_TTL_SECONDS,
                max_seconds: MAX_CHECKPOINT_LEASE_TTL_SECONDS,
            });
        }
        if params.min_custody_adapter_version < MIN_CUSTODY_ADAPTER_VERSION
            || params.max_target_custody_adapter_version > MAX_CUSTODY_ADAPTER_VERSION
            || params.max_target_custody_adapter_version <= params.min_custody_adapter_version
        {
            return Err(
                IdentityStageSettingsError::CustodyAdapterVersionBoundsInvalid {
                    min_version: params.min_custody_adapter_version,
                    max_target_version: params.max_target_custody_adapter_version,
                    floor_version: MIN_CUSTODY_ADAPTER_VERSION,
                    ceiling_version: MAX_CUSTODY_ADAPTER_VERSION,
                },
            );
        }
        Ok(Self {
            schema_version: params.schema_version,
            argon2id_preset: params.argon2id_preset,
            argon2id_params: params.argon2id_params,
            tau_soft_freshness_seconds: params.tau_soft_freshness_seconds,
            quorum_endpoint_count: params.quorum_endpoint_count,
            quorum_agreement_threshold: params.quorum_agreement_threshold,
            overflow_envelope_chunk_size: params.overflow_envelope_chunk_size,
            max_overflow_envelope_chunks: params.max_overflow_envelope_chunks,
            max_revocation_view_age_seconds: params.max_revocation_view_age_seconds,
            minimum_revocation_tier: params.minimum_revocation_tier,
            custody_upgrade_policy: params.custody_upgrade_policy,
            min_custody_adapter_version: params.min_custody_adapter_version,
            max_target_custody_adapter_version: params.max_target_custody_adapter_version,
            default_checkpoint_lease_ttl_seconds: params.default_checkpoint_lease_ttl_seconds,
            default_submission_mode: params.default_submission_mode,
        })
    }

    /// Admits raw untrusted JSON bytes under pre-parse byte, UTF-8, depth, and duplicate-key ceilings (`XA-01`).
    pub fn admit_json_bytes(raw_json: &[u8]) -> IdentityStageSettingsReturn {
        json_intake::admit_settings_json_bytes(raw_json)
    }

    /// Admits a pre-parsed `serde_json::Value` under structural depth, key-count, schema-version, and bound checks (`XA-01`).
    pub fn admit_json_value(document: &serde_json::Value) -> IdentityStageSettingsReturn {
        json_intake::admit_settings_json_value(document)
    }

    /// Admitted configuration document schema version.
    #[must_use]
    pub const fn schema_version(&self) -> IdentityStageSettingsSchemaVersion {
        self.schema_version
    }

    /// Owning `identity-stage-port` member identifier (always [`IdentityStageIdentifier::AccountLifecycle`]).
    #[must_use]
    pub const fn member_identifier(&self) -> IdentityStageIdentifier {
        IdentityStageIdentifier::AccountLifecycle
    }

    /// Selected `Argon2id` preset identifier.
    #[must_use]
    pub const fn argon2id_preset(&self) -> Argon2idPresetIdentifier {
        self.argon2id_preset
    }

    /// Effective validated `Argon2id` parameter triple.
    #[must_use]
    pub const fn argon2id_params(&self) -> Argon2idParameterSet {
        self.argon2id_params
    }

    /// `XA-06` `τ_soft` quorum freshness window in seconds.
    #[must_use]
    pub const fn tau_soft_freshness_seconds(&self) -> u32 {
        self.tau_soft_freshness_seconds
    }

    /// Configured `XA-06` quorum endpoint count.
    #[must_use]
    pub const fn quorum_endpoint_count(&self) -> u16 {
        self.quorum_endpoint_count
    }

    /// Strict-majority `XA-06` quorum agreement threshold.
    #[must_use]
    pub const fn quorum_agreement_threshold(&self) -> u16 {
        self.quorum_agreement_threshold
    }

    /// `IW-05` `PersistEntitlementEnvelope` overflow backfill chunk size.
    #[must_use]
    pub const fn overflow_envelope_chunk_size(&self) -> u16 {
        self.overflow_envelope_chunk_size
    }

    /// `IW-05` maximum overflow backfill chunk count.
    #[must_use]
    pub const fn max_overflow_envelope_chunks(&self) -> u16 {
        self.max_overflow_envelope_chunks
    }

    /// `EC-04` revocation-view age ceiling in seconds.
    #[must_use]
    pub const fn max_revocation_view_age_seconds(&self) -> u32 {
        self.max_revocation_view_age_seconds
    }

    /// Minimum settlement finality tier accepted for `EC-04` revocation views.
    #[must_use]
    pub const fn minimum_revocation_tier(&self) -> SettlementTierIdentifier {
        self.minimum_revocation_tier
    }

    /// `IW-02` custody-upgrade version progression policy.
    #[must_use]
    pub const fn custody_upgrade_policy(&self) -> CustodyUpgradeVersionPolicy {
        self.custody_upgrade_policy
    }

    /// Minimum admitted `IW-02` custody adapter schema version.
    #[must_use]
    pub const fn min_custody_adapter_version(&self) -> u32 {
        self.min_custody_adapter_version
    }

    /// Maximum admitted `IW-02` custody adapter target version.
    #[must_use]
    pub const fn max_target_custody_adapter_version(&self) -> u32 {
        self.max_target_custody_adapter_version
    }

    /// Default `XA-03` checkpoint lease TTL in seconds.
    #[must_use]
    pub const fn default_checkpoint_lease_ttl_seconds(&self) -> u32 {
        self.default_checkpoint_lease_ttl_seconds
    }

    /// Default `LC-13` on-chain submission funding mode.
    #[must_use]
    pub const fn default_submission_mode(&self) -> IdentitySubmissionMode {
        self.default_submission_mode
    }

    /// Validates untrusted `.ctrecovery.json` `Argon2id` parameters against the hard `XA-01` bounds.
    pub fn validate_argon2id_intake(
        &self,
        params: Argon2idParameterSetConstructorParams,
    ) -> Argon2idParameterSetReturn {
        let _ = self.argon2id_params;
        Argon2idParameterSet::try_new(params)
    }

    /// Enforces `IW-02` / `IW-04` custody-upgrade version progression under the configured policy and window.
    pub fn validate_custody_upgrade_versions(
        &self,
        params: CustodyUpgradeVersionCheckParams,
    ) -> CustodyUpgradeVersionCheckReturn {
        let refused = IdentityStageSettingsError::CustodyUpgradeVersionRefused {
            policy: self.custody_upgrade_policy,
            previous_version: params.previous_version,
            target_version: params.target_version,
            min_version: self.min_custody_adapter_version,
            max_target_version: self.max_target_custody_adapter_version,
        };
        if params.previous_version < self.min_custody_adapter_version
            || params.target_version <= params.previous_version
            || params.target_version > self.max_target_custody_adapter_version
        {
            return Err(refused);
        }
        match self.custody_upgrade_policy {
            CustodyUpgradeVersionPolicy::StrictNextVersion => {
                if params.previous_version.checked_add(1) != Some(params.target_version) {
                    return Err(refused);
                }
                Ok(())
            }
            CustodyUpgradeVersionPolicy::AnyStrictlyAdvancing => Ok(()),
        }
    }

    /// Partitions `total_envelopes` into `<= 256` inline recovery entries plus bounded checkpointed `PersistEntitlementEnvelope` overflow chunks (`IW-05`).
    pub fn plan_overflow_envelope_chunks(
        &self,
        total_envelopes: usize,
    ) -> OverflowEnvelopeChunkPlanReturn {
        let inline_cap = usize::from(RECOVER_ROOT_INLINE_ENVELOPE_CAP);
        if total_envelopes <= inline_cap {
            let inline_count =
                u16::try_from(total_envelopes).unwrap_or(RECOVER_ROOT_INLINE_ENVELOPE_CAP);
            return Ok(OverflowEnvelopeChunkPlan {
                inline_count,
                overflow_count: 0,
                chunk_size: self.overflow_envelope_chunk_size,
                chunk_count: 0,
            });
        }
        let overflow_count = total_envelopes.saturating_sub(inline_cap);
        let max_overflow_capacity = usize::from(self.max_overflow_envelope_chunks)
            .checked_mul(usize::from(self.overflow_envelope_chunk_size))
            .unwrap_or(0);
        if overflow_count > max_overflow_capacity {
            return Err(
                IdentityStageSettingsError::OverflowEnvelopeCountExceedsCapacity {
                    overflow_count,
                    max_overflow_capacity,
                },
            );
        }
        let chunk_count_usize =
            overflow_count.div_ceil(usize::from(self.overflow_envelope_chunk_size));
        let chunk_count =
            u16::try_from(chunk_count_usize).unwrap_or(self.max_overflow_envelope_chunks);
        Ok(OverflowEnvelopeChunkPlan {
            inline_count: RECOVER_ROOT_INLINE_ENVELOPE_CAP,
            overflow_count,
            chunk_size: self.overflow_envelope_chunk_size,
            chunk_count,
        })
    }
}
