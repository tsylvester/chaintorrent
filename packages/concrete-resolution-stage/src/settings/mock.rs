//! Owned-object `<Type>Overrides` and `build_<type>` test-support builders for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use resolution_stage_port::declaration::{
    HealthProbeComponent, ResolutionConsentStateConstructorParamsOverrides,
    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides, ResolutionOperatingMode,
    ResolutionPrefetchPolicyConstructorParamsOverrides, ResolutionStageIdentifier,
    build_resolution_consent_state, build_resolution_grant_request_batch_policy,
    build_resolution_health_probe_policy, build_resolution_hedge_deadline_policy,
    build_resolution_prefetch_policy,
};

use super::interface::{
    DEFAULT_AUTOMATIC_GRANT_REQUESTS_CONSENTED, DEFAULT_BOUNDED_GRANT_WAIT_MILLIS,
    DEFAULT_CAIP2_NAMESPACE, DEFAULT_CIPHERTEXT_PREFETCH_CONSENTED,
    DEFAULT_DEFER_PREFETCH_ON_BATTERY_POWER, DEFAULT_DEFER_PREFETCH_ON_METERED_NETWORK,
    DEFAULT_FIRST_RUN_DOUBLING_DISCLOSED, DEFAULT_GRANT_REQUEST_BATCH_SIZE,
    DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS, DEFAULT_HEDGE_DELAY_MILLIS, DEFAULT_OPERATING_MODE,
    DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS, DEFAULT_PREFETCH_CONCURRENCY, GrantBatchSettingsInput,
    PrefetchSettingsInput, SETTINGS_SCHEMA_VERSION_V1, Settings, SettingsConstructorParams,
    SettingsRegressionCase,
};

/// Field-level overrides for [`build_grant_batch_settings_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantBatchSettingsInputOverrides {
    /// Override for [`GrantBatchSettingsInput::max_batch_size`].
    pub max_batch_size: Option<u16>,
    /// Override for [`GrantBatchSettingsInput::caip2_namespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
}

/// Builds a valid [`GrantBatchSettingsInput`] with optional field overrides.
#[must_use]
pub fn build_grant_batch_settings_input(
    overrides: GrantBatchSettingsInputOverrides,
) -> GrantBatchSettingsInput {
    GrantBatchSettingsInput {
        max_batch_size: overrides
            .max_batch_size
            .unwrap_or(DEFAULT_GRANT_REQUEST_BATCH_SIZE),
        caip2_namespace: overrides.caip2_namespace.unwrap_or(DEFAULT_CAIP2_NAMESPACE),
    }
}

/// Field-level overrides for [`build_prefetch_settings_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrefetchSettingsInputOverrides {
    /// Override for [`PrefetchSettingsInput::max_concurrency`].
    pub max_concurrency: Option<u16>,
    /// Override for [`PrefetchSettingsInput::defer_on_metered_network`].
    pub defer_on_metered_network: Option<bool>,
    /// Override for [`PrefetchSettingsInput::defer_on_battery_power`].
    pub defer_on_battery_power: Option<bool>,
}

/// Builds a valid [`PrefetchSettingsInput`] with optional field overrides.
#[must_use]
pub fn build_prefetch_settings_input(
    overrides: PrefetchSettingsInputOverrides,
) -> PrefetchSettingsInput {
    PrefetchSettingsInput {
        max_concurrency: overrides
            .max_concurrency
            .unwrap_or(DEFAULT_PREFETCH_CONCURRENCY),
        defer_on_metered_network: overrides
            .defer_on_metered_network
            .unwrap_or(DEFAULT_DEFER_PREFETCH_ON_METERED_NETWORK),
        defer_on_battery_power: overrides
            .defer_on_battery_power
            .unwrap_or(DEFAULT_DEFER_PREFETCH_ON_BATTERY_POWER),
    }
}

/// Field-level overrides for [`build_settings_constructor_params`] and [`build_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsConstructorParamsOverrides {
    /// Override for [`SettingsConstructorParams::schema_version`].
    pub schema_version: Option<u16>,
    /// Override for [`SettingsConstructorParams::operating_mode`].
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Override for [`SettingsConstructorParams::automatic_grant_requests_consented`].
    pub automatic_grant_requests_consented: Option<bool>,
    /// Override for [`SettingsConstructorParams::ciphertext_prefetch_consented`].
    pub ciphertext_prefetch_consented: Option<bool>,
    /// Override for [`SettingsConstructorParams::first_run_doubling_disclosed`].
    pub first_run_doubling_disclosed: Option<bool>,
    /// Override for [`SettingsConstructorParams::hedge_delay_millis`].
    pub hedge_delay_millis: Option<u64>,
    /// Override for [`SettingsConstructorParams::bounded_grant_wait_millis`].
    pub bounded_grant_wait_millis: Option<u64>,
    /// Override for [`SettingsConstructorParams::health_probe_deadline_millis`].
    pub health_probe_deadline_millis: Option<u64>,
    /// Override for [`SettingsConstructorParams::required_health_probe_components`].
    pub required_health_probe_components: Option<BTreeSet<HealthProbeComponent>>,
    /// Override for [`SettingsConstructorParams::grant_batch`].
    pub grant_batch: Option<Option<GrantBatchSettingsInput>>,
    /// Override for [`SettingsConstructorParams::prefetch`].
    pub prefetch: Option<Option<PrefetchSettingsInput>>,
    /// Override for [`SettingsConstructorParams::outage_packument_max_versions`].
    pub outage_packument_max_versions: Option<u16>,
}

/// Builds valid mode-consistent [`SettingsConstructorParams`] with optional field overrides.
#[must_use]
pub fn build_settings_constructor_params(
    overrides: SettingsConstructorParamsOverrides,
) -> SettingsConstructorParams {
    let operating_mode = overrides.operating_mode.unwrap_or(DEFAULT_OPERATING_MODE);
    let (
        default_grant_consent,
        default_prefetch_consent,
        default_doubling_disclosed,
        default_components,
        default_grant_batch,
        default_prefetch,
    ) = match operating_mode {
        ResolutionOperatingMode::DefaultHedged => (
            DEFAULT_AUTOMATIC_GRANT_REQUESTS_CONSENTED,
            DEFAULT_CIPHERTEXT_PREFETCH_CONSENTED,
            DEFAULT_FIRST_RUN_DOUBLING_DISCLOSED,
            HealthProbeComponent::ALL
                .into_iter()
                .collect::<BTreeSet<_>>(),
            Some(build_grant_batch_settings_input(
                GrantBatchSettingsInputOverrides::default(),
            )),
            Some(build_prefetch_settings_input(
                PrefetchSettingsInputOverrides::default(),
            )),
        ),
        ResolutionOperatingMode::CacheOnly => (
            false,
            false,
            false,
            BTreeSet::from([
                HealthProbeComponent::PlaintextCas,
                HealthProbeComponent::IngestEndpoint,
            ]),
            None,
            None,
        ),
    };

    SettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(SETTINGS_SCHEMA_VERSION_V1),
        operating_mode,
        automatic_grant_requests_consented: overrides
            .automatic_grant_requests_consented
            .unwrap_or(default_grant_consent),
        ciphertext_prefetch_consented: overrides
            .ciphertext_prefetch_consented
            .unwrap_or(default_prefetch_consent),
        first_run_doubling_disclosed: overrides
            .first_run_doubling_disclosed
            .unwrap_or(default_doubling_disclosed),
        hedge_delay_millis: overrides
            .hedge_delay_millis
            .unwrap_or(DEFAULT_HEDGE_DELAY_MILLIS),
        bounded_grant_wait_millis: overrides
            .bounded_grant_wait_millis
            .unwrap_or(DEFAULT_BOUNDED_GRANT_WAIT_MILLIS),
        health_probe_deadline_millis: overrides
            .health_probe_deadline_millis
            .unwrap_or(DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS),
        required_health_probe_components: overrides
            .required_health_probe_components
            .unwrap_or(default_components),
        grant_batch: overrides.grant_batch.unwrap_or(default_grant_batch),
        prefetch: overrides.prefetch.unwrap_or(default_prefetch),
        outage_packument_max_versions: overrides
            .outage_packument_max_versions
            .unwrap_or(DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS),
    }
}

/// Builds a valid [`Settings`] product from optional [`SettingsConstructorParamsOverrides`].
#[must_use]
pub fn build_settings(overrides: SettingsConstructorParamsOverrides) -> Settings {
    let params = build_settings_constructor_params(overrides);
    match Settings::try_new(params) {
        Ok(settings) => settings,
        Err(_) => Settings {
            schema_version: SETTINGS_SCHEMA_VERSION_V1,
            member_id: ResolutionStageIdentifier::HedgedResolution,
            operating_mode: DEFAULT_OPERATING_MODE,
            consent_state: build_resolution_consent_state(
                ResolutionConsentStateConstructorParamsOverrides::default(),
            ),
            hedge_policy: build_resolution_hedge_deadline_policy(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides::default(),
            ),
            grant_batch_policy: Some(build_resolution_grant_request_batch_policy(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides::default(),
            )),
            prefetch_policy: Some(build_resolution_prefetch_policy(
                ResolutionPrefetchPolicyConstructorParamsOverrides::default(),
            )),
            health_probe_policy: build_resolution_health_probe_policy(
                ResolutionHealthProbePolicyConstructorParamsOverrides::default(),
            ),
            outage_packument_max_versions: DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS,
            health_probe_secret_custody_class: SecretCustodyClass::CustodyProtected,
        },
    }
}

/// Field-level overrides for [`build_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsRegressionCaseOverrides {
    /// Override for [`SettingsRegressionCase::raw_input`].
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`SettingsRegressionCase`] fixture with optional overrides.
#[must_use]
pub fn build_settings_regression_case(
    overrides: SettingsRegressionCaseOverrides,
) -> SettingsRegressionCase {
    SettingsRegressionCase {
        raw_input: overrides.raw_input.unwrap_or_else(|| b"{}".to_vec()),
    }
}
