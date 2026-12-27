//! Validated [`super::Settings::try_new`] construction and read-only accessors for [`super`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use resolution_stage_port::declaration::{
    MAX_OUTAGE_PACKUMENT_VERSIONS, ResolutionConsentState, ResolutionConsentStateConstructorParams,
    ResolutionGrantRequestBatchPolicy, ResolutionGrantRequestBatchPolicyConstructorParams,
    ResolutionHealthProbePolicy, ResolutionHealthProbePolicyConstructorParams,
    ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParams,
    ResolutionOperatingMode, ResolutionPrefetchPolicy, ResolutionPrefetchPolicyConstructorParams,
    ResolutionStageIdentifier,
};

use super::interface::{
    MIN_OUTAGE_PACKUMENT_VERSIONS, ResolutionSettingsError, SETTINGS_SCHEMA_VERSION_V1, Settings,
    SettingsAdmissionReturn, SettingsConstructorParams,
};

impl Settings {
    /// Validates and constructs [`Settings`] from typed [`SettingsConstructorParams`].
    pub fn try_new(params: SettingsConstructorParams) -> SettingsAdmissionReturn {
        if params.schema_version != SETTINGS_SCHEMA_VERSION_V1 {
            return Err(ResolutionSettingsError::UnsupportedSchemaVersion {
                actual_version: params.schema_version,
                expected_version: SETTINGS_SCHEMA_VERSION_V1,
            });
        }

        match params.operating_mode {
            ResolutionOperatingMode::CacheOnly => {
                if params.grant_batch.is_some() || params.prefetch.is_some() {
                    return Err(ResolutionSettingsError::CacheOnlyForbidsGrantOrPrefetchPolicy);
                }
            }
            ResolutionOperatingMode::DefaultHedged => {
                if params.grant_batch.is_none() || params.prefetch.is_none() {
                    return Err(
                        ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy,
                    );
                }
            }
        }

        if params.outage_packument_max_versions < MIN_OUTAGE_PACKUMENT_VERSIONS
            || params.outage_packument_max_versions > MAX_OUTAGE_PACKUMENT_VERSIONS
        {
            return Err(
                ResolutionSettingsError::OutagePackumentVersionLimitOutOfBounds {
                    actual_limit: params.outage_packument_max_versions,
                    min_limit: MIN_OUTAGE_PACKUMENT_VERSIONS,
                    max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS,
                },
            );
        }

        let consent_state =
            ResolutionConsentState::try_new(ResolutionConsentStateConstructorParams {
                operating_mode: params.operating_mode,
                automatic_grant_requests_consented: params.automatic_grant_requests_consented,
                ciphertext_prefetch_consented: params.ciphertext_prefetch_consented,
                first_run_doubling_disclosed: params.first_run_doubling_disclosed,
            })
            .map_err(ResolutionSettingsError::DeclarationPolicy)?;

        let hedge_policy = ResolutionHedgeDeadlinePolicy::try_new(
            ResolutionHedgeDeadlinePolicyConstructorParams {
                operating_mode: params.operating_mode,
                hedge_delay_millis: params.hedge_delay_millis,
                bounded_grant_wait_millis: params.bounded_grant_wait_millis,
                source_sequence: params.operating_mode.canonical_source_sequence().to_vec(),
                non_blocking_upstream_serve: true,
            },
        )
        .map_err(ResolutionSettingsError::DeclarationPolicy)?;

        let (grant_batch_policy, prefetch_policy, health_probe_secret_custody_class) = match params
            .operating_mode
        {
            ResolutionOperatingMode::DefaultHedged => {
                let Some(grant_input) = params.grant_batch else {
                    return Err(
                        ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy,
                    );
                };
                let Some(prefetch_input) = params.prefetch else {
                    return Err(
                        ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy,
                    );
                };
                let require_zero_price_on_base = match grant_input.caip2_namespace {
                    Caip2ChainNamespace::Eip155 => true,
                    Caip2ChainNamespace::ChainPq => false,
                };
                let grant_policy = ResolutionGrantRequestBatchPolicy::try_new(
                    ResolutionGrantRequestBatchPolicyConstructorParams {
                        max_batch_size: grant_input.max_batch_size,
                        caip2_namespace: grant_input.caip2_namespace,
                        require_zero_price_on_base,
                        skip_held_absent_and_dead_roots: true,
                        priced_assets_notice_only: true,
                        require_key_and_pop_registration_ahead: true,
                    },
                )
                .map_err(ResolutionSettingsError::DeclarationPolicy)?;
                let prefetch_policy =
                    ResolutionPrefetchPolicy::try_new(ResolutionPrefetchPolicyConstructorParams {
                        max_concurrency: prefetch_input.max_concurrency,
                        respect_bandwidth_limit: true,
                        defer_on_metered_network: prefetch_input.defer_on_metered_network,
                        defer_on_battery_power: prefetch_input.defer_on_battery_power,
                        enforce_ciphertext_store_quota: true,
                        pin_and_seed_until_grant_lands: true,
                        refetch_on_set_mismatch: true,
                    })
                    .map_err(ResolutionSettingsError::DeclarationPolicy)?;
                (
                    Some(grant_policy),
                    Some(prefetch_policy),
                    SecretCustodyClass::CustodyProtected,
                )
            }
            ResolutionOperatingMode::CacheOnly => (None, None, SecretCustodyClass::MemoryOnly),
        };

        let health_probe_policy =
            ResolutionHealthProbePolicy::try_new(ResolutionHealthProbePolicyConstructorParams {
                operating_mode: params.operating_mode,
                probe_deadline_millis: params.health_probe_deadline_millis,
                required_components: params.required_health_probe_components,
            })
            .map_err(ResolutionSettingsError::DeclarationPolicy)?;

        Ok(Self {
            schema_version: params.schema_version,
            member_id: ResolutionStageIdentifier::HedgedResolution,
            operating_mode: params.operating_mode,
            consent_state,
            hedge_policy,
            grant_batch_policy,
            prefetch_policy,
            health_probe_policy,
            outage_packument_max_versions: params.outage_packument_max_versions,
            health_probe_secret_custody_class,
        })
    }

    /// Returns the admitted configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the owning [`ResolutionStageIdentifier`] (`HedgedResolution`).
    #[must_use]
    pub const fn member_id(&self) -> ResolutionStageIdentifier {
        self.member_id
    }

    /// Returns the admitted [`ResolutionOperatingMode`].
    #[must_use]
    pub const fn operating_mode(&self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns the validated [`ResolutionConsentState`].
    #[must_use]
    pub const fn consent_state(&self) -> ResolutionConsentState {
        self.consent_state
    }

    /// Returns a reference to the validated [`ResolutionHedgeDeadlinePolicy`].
    #[must_use]
    pub const fn hedge_policy(&self) -> &ResolutionHedgeDeadlinePolicy {
        &self.hedge_policy
    }

    /// Returns the validated per-source hedge delay in milliseconds.
    #[must_use]
    pub const fn hedge_delay_millis(&self) -> u64 {
        self.hedge_policy.hedge_delay_millis()
    }

    /// Returns the validated bounded grant-wait budget in milliseconds.
    #[must_use]
    pub const fn bounded_grant_wait_millis(&self) -> u64 {
        self.hedge_policy.bounded_grant_wait_millis()
    }

    /// Returns the optional validated [`ResolutionGrantRequestBatchPolicy`] (`Some` in `DefaultHedged`, `None` in `CacheOnly`).
    #[must_use]
    pub const fn grant_batch_policy(&self) -> Option<ResolutionGrantRequestBatchPolicy> {
        self.grant_batch_policy
    }

    /// Returns the optional validated [`ResolutionPrefetchPolicy`] (`Some` in `DefaultHedged`, `None` in `CacheOnly`).
    #[must_use]
    pub const fn prefetch_policy(&self) -> Option<ResolutionPrefetchPolicy> {
        self.prefetch_policy
    }

    /// Returns a reference to the validated [`ResolutionHealthProbePolicy`].
    #[must_use]
    pub const fn health_probe_policy(&self) -> &ResolutionHealthProbePolicy {
        &self.health_probe_policy
    }

    /// Returns the validated active health-probe deadline in milliseconds.
    #[must_use]
    pub const fn health_probe_deadline_millis(&self) -> u64 {
        self.health_probe_policy.probe_deadline_millis()
    }

    /// Returns the validated `PR-09` outage packument maximum version expansion ceiling.
    #[must_use]
    pub const fn outage_packument_max_versions(&self) -> u16 {
        self.outage_packument_max_versions
    }

    /// Returns the [`SecretCustodyClass`] governing active health probes (`CustodyProtected` in `DefaultHedged`, `MemoryOnly` in `CacheOnly`).
    #[must_use]
    pub const fn health_probe_secret_custody_class(&self) -> SecretCustodyClass {
        self.health_probe_secret_custody_class
    }

    /// Returns whether chain, relayer, or swarm traffic is permitted under the admitted operating mode (`SI-20`).
    #[must_use]
    pub const fn permits_chain_relayer_or_swarm_traffic(&self) -> bool {
        self.operating_mode.permits_chain_relayer_or_swarm_traffic()
    }
}
