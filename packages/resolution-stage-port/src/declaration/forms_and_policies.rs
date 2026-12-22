//! Form-descriptor projections and validated consent, hedge, grant-batch, prefetch, and health-probe policies.

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    HealthProbeComponent, MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS,
    MAX_HEALTH_PROBE_DEADLINE_MILLIS, MAX_HEDGE_DELAY_MILLIS, MAX_PREFETCH_CONCURRENCY,
    MIN_GRANT_REQUEST_BATCH_SIZE, MIN_GRANT_WAIT_BUDGET_MILLIS, MIN_HEALTH_PROBE_DEADLINE_MILLIS,
    MIN_HEDGE_DELAY_MILLIS, MIN_PREFETCH_CONCURRENCY, ResolutionOperatingMode,
    ResolutionSourceStage, ResolutionStageFinalityMode, ResolutionStageInputSlot,
    ResolutionStageOperationKind,
};
use super::interface_forms_and_policies::{
    ResolutionConsentState, ResolutionConsentStateConstructorParams,
    ResolutionConsentStateTryNewReturn, ResolutionGrantRequestBatchPolicy,
    ResolutionGrantRequestBatchPolicyConstructorParams,
    ResolutionGrantRequestBatchPolicyTryNewReturn, ResolutionHealthProbePolicy,
    ResolutionHealthProbePolicyConstructorParams, ResolutionHealthProbePolicyTryNewReturn,
    ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParams,
    ResolutionHedgeDeadlinePolicyTryNewReturn, ResolutionPrefetchPolicy,
    ResolutionPrefetchPolicyConstructorParams, ResolutionPrefetchPolicyTryNewReturn,
    ResolutionStageInputForm, ResolutionStageOutputForm,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;

impl ResolutionStageInputForm {
    /// Returns the owning [`ResolutionStageOperationKind`] for this input form descriptor.
    #[must_use]
    pub const fn operation_kind(&self) -> ResolutionStageOperationKind {
        match self {
            Self::ResolvePackageCacheOnly { .. } | Self::ResolvePackageHedged { .. } => {
                ResolutionStageOperationKind::ResolvePackage
            }
            Self::SynthesizeOutagePackument { .. } => {
                ResolutionStageOperationKind::SynthesizeOutagePackument
            }
            Self::EnqueueGrantRequestBatch { .. } => {
                ResolutionStageOperationKind::EnqueueGrantRequestBatch
            }
            Self::PrefetchSetMatch { .. } => ResolutionStageOperationKind::PrefetchSetMatch,
            Self::EvaluateIndependenceHealth { .. } => {
                ResolutionStageOperationKind::EvaluateIndependenceHealth
            }
        }
    }

    /// Returns the [`ResolutionStageInputSlot`] for this input form descriptor.
    #[must_use]
    pub const fn input_slot(&self) -> ResolutionStageInputSlot {
        match self {
            Self::ResolvePackageCacheOnly { .. } | Self::ResolvePackageHedged { .. } => {
                ResolutionStageInputSlot::PackageRequest
            }
            Self::SynthesizeOutagePackument { .. } => ResolutionStageInputSlot::OutageAliasQuery,
            Self::EnqueueGrantRequestBatch { .. } => ResolutionStageInputSlot::GrantRequestBatch,
            Self::PrefetchSetMatch { .. } => ResolutionStageInputSlot::SetMatchPrefetch,
            Self::EvaluateIndependenceHealth { .. } => ResolutionStageInputSlot::HealthProbeQuery,
        }
    }

    /// Returns the required [`ResolutionOperatingMode`] for this input form descriptor.
    #[must_use]
    pub const fn required_operating_mode(&self) -> ResolutionOperatingMode {
        match self {
            Self::ResolvePackageCacheOnly { .. } => ResolutionOperatingMode::CacheOnly,
            Self::ResolvePackageHedged { .. }
            | Self::SynthesizeOutagePackument { .. }
            | Self::EnqueueGrantRequestBatch { .. }
            | Self::PrefetchSetMatch { .. } => ResolutionOperatingMode::DefaultHedged,
            Self::EvaluateIndependenceHealth { operating_mode, .. } => *operating_mode,
        }
    }

    /// Returns the declared [`ResolutionStageFinalityMode`] when this input form governs a lease-fenced write path.
    #[must_use]
    pub const fn declared_finality_mode(&self) -> Option<ResolutionStageFinalityMode> {
        match self {
            Self::EnqueueGrantRequestBatch { finality_mode, .. }
            | Self::PrefetchSetMatch { finality_mode, .. } => Some(*finality_mode),
            Self::ResolvePackageCacheOnly { .. }
            | Self::ResolvePackageHedged { .. }
            | Self::SynthesizeOutagePackument { .. }
            | Self::EvaluateIndependenceHealth { .. } => None,
        }
    }
}

impl ResolutionStageOutputForm {
    /// Returns the owning [`ResolutionStageOperationKind`] for this output form descriptor.
    #[must_use]
    pub const fn operation_kind(&self) -> ResolutionStageOperationKind {
        match self {
            Self::ResolvedPackageCacheOnly { .. } | Self::ResolvedPackageHedged { .. } => {
                ResolutionStageOperationKind::ResolvePackage
            }
            Self::SynthesizedOutagePackument { .. } => {
                ResolutionStageOperationKind::SynthesizeOutagePackument
            }
            Self::EnqueuedGrantRequestBatch { .. } => {
                ResolutionStageOperationKind::EnqueueGrantRequestBatch
            }
            Self::PrefetchedSetMatch { .. } => ResolutionStageOperationKind::PrefetchSetMatch,
            Self::EvaluatedIndependenceHealth { .. } => {
                ResolutionStageOperationKind::EvaluateIndependenceHealth
            }
        }
    }

    /// Returns the [`ResolutionStageInputSlot`] from which this output form inherits properties.
    #[must_use]
    pub const fn inherited_input_slot(&self) -> ResolutionStageInputSlot {
        match self {
            Self::ResolvedPackageCacheOnly { .. } | Self::ResolvedPackageHedged { .. } => {
                ResolutionStageInputSlot::PackageRequest
            }
            Self::SynthesizedOutagePackument { .. } => ResolutionStageInputSlot::OutageAliasQuery,
            Self::EnqueuedGrantRequestBatch { .. } => ResolutionStageInputSlot::GrantRequestBatch,
            Self::PrefetchedSetMatch { .. } => ResolutionStageInputSlot::SetMatchPrefetch,
            Self::EvaluatedIndependenceHealth { .. } => ResolutionStageInputSlot::HealthProbeQuery,
        }
    }

    /// Returns the declared [`ResolutionStageFinalityMode`] when this output form belongs to a lease-fenced write path.
    #[must_use]
    pub const fn declared_finality_mode(&self) -> Option<ResolutionStageFinalityMode> {
        match self {
            Self::EnqueuedGrantRequestBatch { finality_mode, .. }
            | Self::PrefetchedSetMatch { finality_mode, .. } => Some(*finality_mode),
            Self::ResolvedPackageCacheOnly { .. }
            | Self::ResolvedPackageHedged { .. }
            | Self::SynthesizedOutagePackument { .. }
            | Self::EvaluatedIndependenceHealth { .. } => None,
        }
    }
}

impl ResolutionConsentState {
    /// Validates and constructs a [`ResolutionConsentState`] enforcing `SI-20` cache-only isolation and doubling disclosure.
    pub const fn try_new(
        params: ResolutionConsentStateConstructorParams,
    ) -> ResolutionConsentStateTryNewReturn {
        let any_consented =
            params.automatic_grant_requests_consented || params.ciphertext_prefetch_consented;
        match params.operating_mode {
            ResolutionOperatingMode::CacheOnly => {
                if any_consented {
                    return Err(ResolutionStageDeclarationError::CacheOnlyConsentViolation);
                }
            }
            ResolutionOperatingMode::DefaultHedged => {
                if any_consented && !params.first_run_doubling_disclosed {
                    return Err(
                        ResolutionStageDeclarationError::FirstRunDoublingDisclosureRequired,
                    );
                }
            }
        }
        Ok(Self {
            operating_mode: params.operating_mode,
            automatic_grant_requests_consented: params.automatic_grant_requests_consented,
            ciphertext_prefetch_consented: params.ciphertext_prefetch_consented,
            first_run_doubling_disclosed: params.first_run_doubling_disclosed,
        })
    }

    /// Returns the validated [`ResolutionOperatingMode`].
    #[must_use]
    pub const fn operating_mode(self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns whether automatic grant requests are consented.
    #[must_use]
    pub const fn automatic_grant_requests_consented(self) -> bool {
        self.automatic_grant_requests_consented
    }

    /// Returns whether background ciphertext/sidecar prefetch is consented.
    #[must_use]
    pub const fn ciphertext_prefetch_consented(self) -> bool {
        self.ciphertext_prefetch_consented
    }

    /// Returns whether first-run ~2x disk and bandwidth doubling disclosure was shown.
    #[must_use]
    pub const fn first_run_doubling_disclosed(self) -> bool {
        self.first_run_doubling_disclosed
    }
}

impl ResolutionHedgeDeadlinePolicy {
    /// Validates and constructs a [`ResolutionHedgeDeadlinePolicy`] enforcing `PR-03`, `PR-08`, and `SI-20`.
    pub fn try_new(
        params: ResolutionHedgeDeadlinePolicyConstructorParams,
    ) -> ResolutionHedgeDeadlinePolicyTryNewReturn {
        if params.hedge_delay_millis < MIN_HEDGE_DELAY_MILLIS
            || params.hedge_delay_millis > MAX_HEDGE_DELAY_MILLIS
        {
            return Err(ResolutionStageDeclarationError::HedgeDelayOutOfBounds {
                actual_millis: params.hedge_delay_millis,
                min_millis: MIN_HEDGE_DELAY_MILLIS,
                max_millis: MAX_HEDGE_DELAY_MILLIS,
            });
        }
        if params.bounded_grant_wait_millis < MIN_GRANT_WAIT_BUDGET_MILLIS
            || params.bounded_grant_wait_millis > MAX_GRANT_WAIT_BUDGET_MILLIS
        {
            return Err(
                ResolutionStageDeclarationError::GrantWaitBudgetOutOfBounds {
                    actual_millis: params.bounded_grant_wait_millis,
                    min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS,
                    max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS,
                },
            );
        }
        if params.source_sequence.as_slice() != params.operating_mode.canonical_source_sequence() {
            return Err(
                ResolutionStageDeclarationError::InvalidResolutionSourceSequence {
                    operating_mode: params.operating_mode,
                },
            );
        }
        if !params.non_blocking_upstream_serve {
            return Err(ResolutionStageDeclarationError::BlockingUpstreamServeForbidden);
        }
        Ok(Self {
            operating_mode: params.operating_mode,
            hedge_delay_millis: params.hedge_delay_millis,
            bounded_grant_wait_millis: params.bounded_grant_wait_millis,
            source_sequence: params.source_sequence,
            non_blocking_upstream_serve: params.non_blocking_upstream_serve,
        })
    }

    /// Returns the validated [`ResolutionOperatingMode`].
    #[must_use]
    pub const fn operating_mode(&self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns the per-source hedge delay in milliseconds.
    #[must_use]
    pub const fn hedge_delay_millis(&self) -> u64 {
        self.hedge_delay_millis
    }

    /// Returns the bounded wait budget in milliseconds for ingest-unavailable swarm grant acquisition.
    #[must_use]
    pub const fn bounded_grant_wait_millis(&self) -> u64 {
        self.bounded_grant_wait_millis
    }

    /// Returns the canonical ordered resolution source sequence.
    #[must_use]
    pub fn source_sequence(&self) -> &[ResolutionSourceStage] {
        &self.source_sequence
    }

    /// Returns whether non-blocking upstream serve is enforced (`true`).
    #[must_use]
    pub const fn non_blocking_upstream_serve(&self) -> bool {
        self.non_blocking_upstream_serve
    }
}

impl ResolutionGrantRequestBatchPolicy {
    /// Validates and constructs a [`ResolutionGrantRequestBatchPolicy`] enforcing `PR-10` and `LC-12`.
    pub const fn try_new(
        params: ResolutionGrantRequestBatchPolicyConstructorParams,
    ) -> ResolutionGrantRequestBatchPolicyTryNewReturn {
        if params.max_batch_size < MIN_GRANT_REQUEST_BATCH_SIZE
            || params.max_batch_size > MAX_GRANT_REQUEST_BATCH_SIZE
        {
            return Err(
                ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds {
                    actual_size: params.max_batch_size,
                    min_size: MIN_GRANT_REQUEST_BATCH_SIZE,
                    max_size: MAX_GRANT_REQUEST_BATCH_SIZE,
                },
            );
        }
        match params.caip2_namespace {
            Caip2ChainNamespace::Eip155 => {
                if !params.require_zero_price_on_base {
                    return Err(ResolutionStageDeclarationError::BaseZeroPriceGuardRequired);
                }
            }
            Caip2ChainNamespace::ChainPq => {}
        }
        if !params.skip_held_absent_and_dead_roots
            || !params.priced_assets_notice_only
            || !params.require_key_and_pop_registration_ahead
        {
            return Err(ResolutionStageDeclarationError::MandatoryGrantExclusionPolicyDisabled);
        }
        Ok(Self {
            max_batch_size: params.max_batch_size,
            caip2_namespace: params.caip2_namespace,
            require_zero_price_on_base: params.require_zero_price_on_base,
            skip_held_absent_and_dead_roots: params.skip_held_absent_and_dead_roots,
            priced_assets_notice_only: params.priced_assets_notice_only,
            require_key_and_pop_registration_ahead: params.require_key_and_pop_registration_ahead,
        })
    }

    /// Returns the maximum grant-request batch size.
    #[must_use]
    pub const fn max_batch_size(self) -> u16 {
        self.max_batch_size
    }

    /// Returns the target `CAIP-2` chain namespace.
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        self.caip2_namespace
    }

    /// Returns whether the `$0.00` `Base` zero-price guard is required.
    #[must_use]
    pub const fn require_zero_price_on_base(self) -> bool {
        self.require_zero_price_on_base
    }

    /// Returns whether held, absent, and dead-deployment assets are excluded.
    #[must_use]
    pub const fn skip_held_absent_and_dead_roots(self) -> bool {
        self.skip_held_absent_and_dead_roots
    }

    /// Returns whether priced assets are handled strictly as notice only.
    #[must_use]
    pub const fn priced_assets_notice_only(self) -> bool {
        self.priced_assets_notice_only
    }

    /// Returns whether grant requests queue behind identity key and envelope-key PoP registration.
    #[must_use]
    pub const fn require_key_and_pop_registration_ahead(self) -> bool {
        self.require_key_and_pop_registration_ahead
    }
}

impl ResolutionPrefetchPolicy {
    /// Validates and constructs a [`ResolutionPrefetchPolicy`] enforcing `PR-11`.
    pub const fn try_new(
        params: ResolutionPrefetchPolicyConstructorParams,
    ) -> ResolutionPrefetchPolicyTryNewReturn {
        if params.max_concurrency < MIN_PREFETCH_CONCURRENCY
            || params.max_concurrency > MAX_PREFETCH_CONCURRENCY
        {
            return Err(
                ResolutionStageDeclarationError::PrefetchConcurrencyOutOfBounds {
                    actual_concurrency: params.max_concurrency,
                    min_concurrency: MIN_PREFETCH_CONCURRENCY,
                    max_concurrency: MAX_PREFETCH_CONCURRENCY,
                },
            );
        }
        if !params.respect_bandwidth_limit
            || !params.enforce_ciphertext_store_quota
            || !params.pin_and_seed_until_grant_lands
            || !params.refetch_on_set_mismatch
        {
            return Err(ResolutionStageDeclarationError::MandatoryPrefetchSafetyPolicyDisabled);
        }
        Ok(Self {
            max_concurrency: params.max_concurrency,
            respect_bandwidth_limit: params.respect_bandwidth_limit,
            defer_on_metered_network: params.defer_on_metered_network,
            defer_on_battery_power: params.defer_on_battery_power,
            enforce_ciphertext_store_quota: params.enforce_ciphertext_store_quota,
            pin_and_seed_until_grant_lands: params.pin_and_seed_until_grant_lands,
            refetch_on_set_mismatch: params.refetch_on_set_mismatch,
        })
    }

    /// Returns the maximum background prefetch concurrency.
    #[must_use]
    pub const fn max_concurrency(self) -> u16 {
        self.max_concurrency
    }

    /// Returns whether bandwidth limits are respected.
    #[must_use]
    pub const fn respect_bandwidth_limit(self) -> bool {
        self.respect_bandwidth_limit
    }

    /// Returns whether prefetch defers on metered networks.
    #[must_use]
    pub const fn defer_on_metered_network(self) -> bool {
        self.defer_on_metered_network
    }

    /// Returns whether prefetch defers on battery power.
    #[must_use]
    pub const fn defer_on_battery_power(self) -> bool {
        self.defer_on_battery_power
    }

    /// Returns whether local ciphertext store quota is enforced.
    #[must_use]
    pub const fn enforce_ciphertext_store_quota(self) -> bool {
        self.enforce_ciphertext_store_quota
    }

    /// Returns whether prefetched ciphertext is pinned and blind-seeded until grant settlement.
    #[must_use]
    pub const fn pin_and_seed_until_grant_lands(self) -> bool {
        self.pin_and_seed_until_grant_lands
    }

    /// Returns whether `SET_MATCH` mismatch triggers refetch of a matching deployment.
    #[must_use]
    pub const fn refetch_on_set_mismatch(self) -> bool {
        self.refetch_on_set_mismatch
    }
}

impl ResolutionHealthProbePolicy {
    /// Validates and constructs a [`ResolutionHealthProbePolicy`] enforcing `SI-13` and `SI-20`.
    pub fn try_new(
        params: ResolutionHealthProbePolicyConstructorParams,
    ) -> ResolutionHealthProbePolicyTryNewReturn {
        if params.probe_deadline_millis < MIN_HEALTH_PROBE_DEADLINE_MILLIS
            || params.probe_deadline_millis > MAX_HEALTH_PROBE_DEADLINE_MILLIS
        {
            return Err(
                ResolutionStageDeclarationError::HealthProbeDeadlineOutOfBounds {
                    actual_millis: params.probe_deadline_millis,
                    min_millis: MIN_HEALTH_PROBE_DEADLINE_MILLIS,
                    max_millis: MAX_HEALTH_PROBE_DEADLINE_MILLIS,
                },
            );
        }
        if params.required_components.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyHealthProbeComponents);
        }
        match params.operating_mode {
            ResolutionOperatingMode::CacheOnly => {
                for &component in &params.required_components {
                    if !component.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly) {
                        return Err(
                            ResolutionStageDeclarationError::CacheOnlyDisallowsRemoteHealthComponent {
                                component,
                            },
                        );
                    }
                }
            }
            ResolutionOperatingMode::DefaultHedged => {}
        }
        Ok(Self {
            operating_mode: params.operating_mode,
            probe_deadline_millis: params.probe_deadline_millis,
            required_components: params.required_components,
        })
    }

    /// Returns the validated [`ResolutionOperatingMode`].
    #[must_use]
    pub const fn operating_mode(&self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns the active end-to-end readiness probe deadline in milliseconds.
    #[must_use]
    pub const fn probe_deadline_millis(&self) -> u64 {
        self.probe_deadline_millis
    }

    /// Returns the non-empty ordered set of required health probe components.
    #[must_use]
    pub const fn required_components(&self) -> &BTreeSet<HealthProbeComponent> {
        &self.required_components
    }
}
