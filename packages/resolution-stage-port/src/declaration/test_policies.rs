//! Unit tests proving consent, hedge-deadline, grant-batch, prefetch, and health-probe policy validation.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    HealthProbeComponent, MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS,
    MAX_HEALTH_PROBE_DEADLINE_MILLIS, MAX_HEDGE_DELAY_MILLIS, MAX_PREFETCH_CONCURRENCY,
    MIN_GRANT_REQUEST_BATCH_SIZE, MIN_GRANT_WAIT_BUDGET_MILLIS, MIN_HEALTH_PROBE_DEADLINE_MILLIS,
    MIN_HEDGE_DELAY_MILLIS, MIN_PREFETCH_CONCURRENCY, ResolutionOperatingMode,
    ResolutionSourceStage,
};
use super::interface_forms_and_policies::{
    ResolutionConsentState, ResolutionGrantRequestBatchPolicy, ResolutionHealthProbePolicy,
    ResolutionHedgeDeadlinePolicy, ResolutionPrefetchPolicy,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;
use super::mock::{
    ResolutionConsentStateConstructorParamsOverrides,
    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides,
    ResolutionPrefetchPolicyConstructorParamsOverrides,
    build_resolution_consent_state_constructor_params,
    build_resolution_grant_request_batch_policy_constructor_params,
    build_resolution_health_probe_policy_constructor_params,
    build_resolution_hedge_deadline_policy_constructor_params,
    build_resolution_prefetch_policy_constructor_params,
};

/// Covers: SI-20, BRANCH-CONSENT-CACHE-ONLY-REFUSED, BRANCH-CONSENT-DISCLOSURE-REQUIRED, BRANCH-CONSENT-VALID
/// Contract: `ResolutionConsentState::try_new` refuses enabled consent in `CacheOnly`, refuses default-mode consent without doubling disclosure, and admits valid consent configurations.
/// Arrange: table of consent parameter overrides covering cache-only refusals, missing disclosure refusal, and valid default/cache-only admissions.
/// Act: invoke `ResolutionConsentState::try_new` for each case.
/// Assert: invalid rows return exact whole `ResolutionStageDeclarationError` variants and valid rows return admitted `ResolutionConsentState` preserving fields.
#[test]
fn consent_state_try_new_enforces_cache_only_and_doubling_disclosure_rules() {
    // Arrange
    let error_cases = [
        (
            "BRANCH-CONSENT-CACHE-ONLY-REFUSED grant_requests",
            build_resolution_consent_state_constructor_params(
                ResolutionConsentStateConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    automatic_grant_requests_consented: Some(true),
                    ciphertext_prefetch_consented: Some(false),
                    first_run_doubling_disclosed: Some(true),
                },
            ),
            ResolutionStageDeclarationError::CacheOnlyConsentViolation,
        ),
        (
            "BRANCH-CONSENT-CACHE-ONLY-REFUSED prefetch",
            build_resolution_consent_state_constructor_params(
                ResolutionConsentStateConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    automatic_grant_requests_consented: Some(false),
                    ciphertext_prefetch_consented: Some(true),
                    first_run_doubling_disclosed: Some(true),
                },
            ),
            ResolutionStageDeclarationError::CacheOnlyConsentViolation,
        ),
        (
            "BRANCH-CONSENT-DISCLOSURE-REQUIRED grant_requests",
            build_resolution_consent_state_constructor_params(
                ResolutionConsentStateConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    automatic_grant_requests_consented: Some(true),
                    ciphertext_prefetch_consented: Some(false),
                    first_run_doubling_disclosed: Some(false),
                },
            ),
            ResolutionStageDeclarationError::FirstRunDoublingDisclosureRequired,
        ),
        (
            "BRANCH-CONSENT-DISCLOSURE-REQUIRED prefetch",
            build_resolution_consent_state_constructor_params(
                ResolutionConsentStateConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    automatic_grant_requests_consented: Some(false),
                    ciphertext_prefetch_consented: Some(true),
                    first_run_doubling_disclosed: Some(false),
                },
            ),
            ResolutionStageDeclarationError::FirstRunDoublingDisclosureRequired,
        ),
    ];
    let valid_cache_only = build_resolution_consent_state_constructor_params(
        ResolutionConsentStateConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            automatic_grant_requests_consented: Some(false),
            ciphertext_prefetch_consented: Some(false),
            first_run_doubling_disclosed: Some(false),
        },
    );
    let valid_default = build_resolution_consent_state_constructor_params(Default::default());

    // Act & Assert
    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolutionConsentState::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let admitted_cache = ResolutionConsentState::try_new(valid_cache_only)
        .expect("BRANCH-CONSENT-VALID: cache_only with zero consent");
    assert_eq!(
        admitted_cache.operating_mode(),
        ResolutionOperatingMode::CacheOnly
    );
    assert!(!admitted_cache.automatic_grant_requests_consented());
    assert!(!admitted_cache.ciphertext_prefetch_consented());
    assert!(!admitted_cache.first_run_doubling_disclosed());

    let admitted_default = ResolutionConsentState::try_new(valid_default)
        .expect("BRANCH-CONSENT-VALID: default_hedged with disclosure");
    assert_eq!(
        admitted_default.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert!(admitted_default.automatic_grant_requests_consented());
    assert!(admitted_default.ciphertext_prefetch_consented());
    assert!(admitted_default.first_run_doubling_disclosed());
} // consent_state_try_new_enforces_cache_only_and_doubling_disclosure_rules

/// Covers: PR-03, PR-08, SI-20, BRANCH-HEDGE-DELAY-OUT-OF-BOUNDS, BRANCH-GRANT-WAIT-BUDGET-OUT-OF-BOUNDS, BRANCH-HEDGE-INVALID-SOURCE-SEQUENCE, BRANCH-HEDGE-BLOCKING-UPSTREAM-FORBIDDEN, BRANCH-HEDGE-POLICY-VALID
/// Contract: `ResolutionHedgeDeadlinePolicy::try_new` enforces hedge-delay bounds, grant-wait bounds, exact canonical source sequence, and non-blocking upstream serve.
/// Arrange: table of out-of-bounds, reordered-sequence, blocking-serve, and valid default/cache-only hedge policies.
/// Act: invoke `ResolutionHedgeDeadlinePolicy::try_new` across all cases.
/// Assert: each invalid row returns the exact whole `ResolutionStageDeclarationError` and valid rows preserve fields.
#[test]
fn hedge_deadline_policy_try_new_enforces_bounds_sequence_and_non_blocking_serve() {
    // Arrange
    let over_hedge = MAX_HEDGE_DELAY_MILLIS
        .checked_add(1_u64)
        .expect("MAX_HEDGE_DELAY_MILLIS + 1 fits in u64");
    let over_wait = MAX_GRANT_WAIT_BUDGET_MILLIS
        .checked_add(1_u64)
        .expect("MAX_GRANT_WAIT_BUDGET_MILLIS + 1 fits in u64");
    let error_cases = [
        (
            "BRANCH-HEDGE-DELAY-OUT-OF-BOUNDS zero",
            build_resolution_hedge_deadline_policy_constructor_params(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                    hedge_delay_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::HedgeDelayOutOfBounds {
                actual_millis: 0_u64,
                min_millis: MIN_HEDGE_DELAY_MILLIS,
                max_millis: MAX_HEDGE_DELAY_MILLIS,
            },
        ),
        (
            "BRANCH-HEDGE-DELAY-OUT-OF-BOUNDS above max",
            build_resolution_hedge_deadline_policy_constructor_params(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                    hedge_delay_millis: Some(over_hedge),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::HedgeDelayOutOfBounds {
                actual_millis: over_hedge,
                min_millis: MIN_HEDGE_DELAY_MILLIS,
                max_millis: MAX_HEDGE_DELAY_MILLIS,
            },
        ),
        (
            "BRANCH-GRANT-WAIT-BUDGET-OUT-OF-BOUNDS zero",
            build_resolution_hedge_deadline_policy_constructor_params(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                    bounded_grant_wait_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::GrantWaitBudgetOutOfBounds {
                actual_millis: 0_u64,
                min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS,
                max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS,
            },
        ),
        (
            "BRANCH-GRANT-WAIT-BUDGET-OUT-OF-BOUNDS above max",
            build_resolution_hedge_deadline_policy_constructor_params(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                    bounded_grant_wait_millis: Some(over_wait),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::GrantWaitBudgetOutOfBounds {
                actual_millis: over_wait,
                min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS,
                max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS,
            },
        ),
        (
            "BRANCH-HEDGE-INVALID-SOURCE-SEQUENCE reordered",
            build_resolution_hedge_deadline_policy_constructor_params(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                    source_sequence: Some(vec![
                        ResolutionSourceStage::IngestSource,
                        ResolutionSourceStage::LocalPlaintextCas,
                    ]),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::InvalidResolutionSourceSequence {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ),
        (
            "BRANCH-HEDGE-BLOCKING-UPSTREAM-FORBIDDEN",
            build_resolution_hedge_deadline_policy_constructor_params(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                    non_blocking_upstream_serve: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::BlockingUpstreamServeForbidden,
        ),
    ];
    let valid_params = build_resolution_hedge_deadline_policy_constructor_params(
        ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            ..Default::default()
        },
    );

    // Act & Assert
    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolutionHedgeDeadlinePolicy::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let policy = ResolutionHedgeDeadlinePolicy::try_new(valid_params)
        .expect("BRANCH-HEDGE-POLICY-VALID: cache_only canonical sequence");
    assert_eq!(policy.operating_mode(), ResolutionOperatingMode::CacheOnly);
    assert_eq!(
        policy.source_sequence(),
        ResolutionOperatingMode::CacheOnly.canonical_source_sequence()
    );
    assert!(policy.non_blocking_upstream_serve());
    assert!(policy.hedge_delay_millis() >= MIN_HEDGE_DELAY_MILLIS);
    assert!(policy.bounded_grant_wait_millis() >= MIN_GRANT_WAIT_BUDGET_MILLIS);
} // hedge_deadline_policy_try_new_enforces_bounds_sequence_and_non_blocking_serve

/// Covers: PR-10, LC-12, BRANCH-GRANT-BATCH-SIZE-OUT-OF-BOUNDS, BRANCH-GRANT-BATCH-BASE-ZERO-PRICE-REQUIRED, BRANCH-GRANT-BATCH-EXCLUSIONS-REQUIRED, BRANCH-GRANT-BATCH-POLICY-VALID
/// Contract: `ResolutionGrantRequestBatchPolicy::try_new` enforces batch size bounds, `Base` zero-price guard on `Eip155`, and mandatory `PR-10` exclusion flags.
/// Arrange: table of out-of-bounds, missing Base guard, disabled exclusions, and valid `Eip155`/`ChainPq` policies.
/// Act: invoke `ResolutionGrantRequestBatchPolicy::try_new` across all cases.
/// Assert: invalid rows return exact whole `ResolutionStageDeclarationError` variants and valid rows preserve policy fields.
#[test]
fn grant_request_batch_policy_try_new_enforces_bounds_base_guard_and_exclusions() {
    // Arrange
    let over_batch = MAX_GRANT_REQUEST_BATCH_SIZE
        .checked_add(1_u16)
        .expect("MAX_GRANT_REQUEST_BATCH_SIZE + 1 fits in u16");
    let error_cases = [
        (
            "BRANCH-GRANT-BATCH-SIZE-OUT-OF-BOUNDS zero",
            build_resolution_grant_request_batch_policy_constructor_params(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    max_batch_size: Some(0_u16),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds {
                actual_size: 0_u16,
                min_size: MIN_GRANT_REQUEST_BATCH_SIZE,
                max_size: MAX_GRANT_REQUEST_BATCH_SIZE,
            },
        ),
        (
            "BRANCH-GRANT-BATCH-SIZE-OUT-OF-BOUNDS above max",
            build_resolution_grant_request_batch_policy_constructor_params(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    max_batch_size: Some(over_batch),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds {
                actual_size: over_batch,
                min_size: MIN_GRANT_REQUEST_BATCH_SIZE,
                max_size: MAX_GRANT_REQUEST_BATCH_SIZE,
            },
        ),
        (
            "BRANCH-GRANT-BATCH-BASE-ZERO-PRICE-REQUIRED",
            build_resolution_grant_request_batch_policy_constructor_params(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    require_zero_price_on_base: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::BaseZeroPriceGuardRequired,
        ),
        (
            "BRANCH-GRANT-BATCH-EXCLUSIONS-REQUIRED skip_held",
            build_resolution_grant_request_batch_policy_constructor_params(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    skip_held_absent_and_dead_roots: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::MandatoryGrantExclusionPolicyDisabled,
        ),
        (
            "BRANCH-GRANT-BATCH-EXCLUSIONS-REQUIRED priced_notice_only",
            build_resolution_grant_request_batch_policy_constructor_params(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    priced_assets_notice_only: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::MandatoryGrantExclusionPolicyDisabled,
        ),
        (
            "BRANCH-GRANT-BATCH-EXCLUSIONS-REQUIRED key_and_pop",
            build_resolution_grant_request_batch_policy_constructor_params(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    require_key_and_pop_registration_ahead: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::MandatoryGrantExclusionPolicyDisabled,
        ),
    ];
    let valid_pq = build_resolution_grant_request_batch_policy_constructor_params(
        ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
            caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
            require_zero_price_on_base: Some(false),
            max_batch_size: Some(MAX_GRANT_REQUEST_BATCH_SIZE),
            ..Default::default()
        },
    );

    // Act & Assert
    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolutionGrantRequestBatchPolicy::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let policy = ResolutionGrantRequestBatchPolicy::try_new(valid_pq)
        .expect("BRANCH-GRANT-BATCH-POLICY-VALID: ChainPq max batch");
    assert_eq!(policy.max_batch_size(), MAX_GRANT_REQUEST_BATCH_SIZE);
    assert_eq!(policy.caip2_namespace(), Caip2ChainNamespace::ChainPq);
    assert!(!policy.require_zero_price_on_base());
    assert!(policy.skip_held_absent_and_dead_roots());
    assert!(policy.priced_assets_notice_only());
    assert!(policy.require_key_and_pop_registration_ahead());
} // grant_request_batch_policy_try_new_enforces_bounds_base_guard_and_exclusions

/// Covers: PR-11, BRANCH-PREFETCH-CONCURRENCY-OUT-OF-BOUNDS, BRANCH-PREFETCH-SAFETY-REQUIRED, BRANCH-PREFETCH-POLICY-VALID
/// Contract: `ResolutionPrefetchPolicy::try_new` enforces concurrency bounds and all mandatory `PR-11` safety flags.
/// Arrange: table of out-of-bounds concurrency, each disabled mandatory safety flag, and valid prefetch parameters.
/// Act: invoke `ResolutionPrefetchPolicy::try_new` across all cases.
/// Assert: invalid rows return exact whole `ResolutionStageDeclarationError` variants and valid rows preserve policy fields.
#[test]
fn prefetch_policy_try_new_enforces_concurrency_and_safety_flags() {
    // Arrange
    let over_conc = MAX_PREFETCH_CONCURRENCY
        .checked_add(1_u16)
        .expect("MAX_PREFETCH_CONCURRENCY + 1 fits in u16");
    let error_cases = [
        (
            "BRANCH-PREFETCH-CONCURRENCY-OUT-OF-BOUNDS zero",
            build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    max_concurrency: Some(0_u16),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::PrefetchConcurrencyOutOfBounds {
                actual_concurrency: 0_u16,
                min_concurrency: MIN_PREFETCH_CONCURRENCY,
                max_concurrency: MAX_PREFETCH_CONCURRENCY,
            },
        ),
        (
            "BRANCH-PREFETCH-CONCURRENCY-OUT-OF-BOUNDS above max",
            build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    max_concurrency: Some(over_conc),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::PrefetchConcurrencyOutOfBounds {
                actual_concurrency: over_conc,
                min_concurrency: MIN_PREFETCH_CONCURRENCY,
                max_concurrency: MAX_PREFETCH_CONCURRENCY,
            },
        ),
        (
            "BRANCH-PREFETCH-SAFETY-REQUIRED bandwidth",
            build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    respect_bandwidth_limit: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::MandatoryPrefetchSafetyPolicyDisabled,
        ),
        (
            "BRANCH-PREFETCH-SAFETY-REQUIRED quota",
            build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    enforce_ciphertext_store_quota: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::MandatoryPrefetchSafetyPolicyDisabled,
        ),
        (
            "BRANCH-PREFETCH-SAFETY-REQUIRED pin_and_seed",
            build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    pin_and_seed_until_grant_lands: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::MandatoryPrefetchSafetyPolicyDisabled,
        ),
        (
            "BRANCH-PREFETCH-SAFETY-REQUIRED refetch_on_set_mismatch",
            build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    refetch_on_set_mismatch: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::MandatoryPrefetchSafetyPolicyDisabled,
        ),
    ];
    let valid_params = build_resolution_prefetch_policy_constructor_params(
        ResolutionPrefetchPolicyConstructorParamsOverrides {
            defer_on_metered_network: Some(false),
            defer_on_battery_power: Some(false),
            ..Default::default()
        },
    );

    // Act & Assert
    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolutionPrefetchPolicy::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let policy = ResolutionPrefetchPolicy::try_new(valid_params)
        .expect("BRANCH-PREFETCH-POLICY-VALID: all mandatory flags enabled");
    assert!(policy.max_concurrency() >= MIN_PREFETCH_CONCURRENCY);
    assert!(policy.respect_bandwidth_limit());
    assert!(!policy.defer_on_metered_network());
    assert!(!policy.defer_on_battery_power());
    assert!(policy.enforce_ciphertext_store_quota());
    assert!(policy.pin_and_seed_until_grant_lands());
    assert!(policy.refetch_on_set_mismatch());
} // prefetch_policy_try_new_enforces_concurrency_and_safety_flags

/// Covers: SI-13, SI-20, BRANCH-HEALTH-PROBE-DEADLINE-OUT-OF-BOUNDS, BRANCH-HEALTH-PROBE-COMPONENTS-EMPTY, BRANCH-HEALTH-PROBE-CACHE-ONLY-REMOTE-COMPONENT, BRANCH-HEALTH-PROBE-POLICY-VALID
/// Contract: `ResolutionHealthProbePolicy::try_new` enforces probe deadline bounds, non-empty components, and `CacheOnly` remote-component isolation.
/// Arrange: table of out-of-bounds deadlines, empty component set, cache-only remote component, and valid cache-only policy.
/// Act: invoke `ResolutionHealthProbePolicy::try_new` across all cases.
/// Assert: invalid rows return exact whole `ResolutionStageDeclarationError` variants and valid rows preserve policy fields.
#[test]
fn health_probe_policy_try_new_enforces_deadline_non_empty_and_cache_only_isolation() {
    // Arrange
    let over_deadline = MAX_HEALTH_PROBE_DEADLINE_MILLIS
        .checked_add(1_u64)
        .expect("MAX_HEALTH_PROBE_DEADLINE_MILLIS + 1 fits in u64");
    let error_cases = [
        (
            "BRANCH-HEALTH-PROBE-DEADLINE-OUT-OF-BOUNDS zero",
            build_resolution_health_probe_policy_constructor_params(
                ResolutionHealthProbePolicyConstructorParamsOverrides {
                    probe_deadline_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::HealthProbeDeadlineOutOfBounds {
                actual_millis: 0_u64,
                min_millis: MIN_HEALTH_PROBE_DEADLINE_MILLIS,
                max_millis: MAX_HEALTH_PROBE_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-HEALTH-PROBE-DEADLINE-OUT-OF-BOUNDS above max",
            build_resolution_health_probe_policy_constructor_params(
                ResolutionHealthProbePolicyConstructorParamsOverrides {
                    probe_deadline_millis: Some(over_deadline),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::HealthProbeDeadlineOutOfBounds {
                actual_millis: over_deadline,
                min_millis: MIN_HEALTH_PROBE_DEADLINE_MILLIS,
                max_millis: MAX_HEALTH_PROBE_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-HEALTH-PROBE-COMPONENTS-EMPTY",
            build_resolution_health_probe_policy_constructor_params(
                ResolutionHealthProbePolicyConstructorParamsOverrides {
                    required_components: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyHealthProbeComponents,
        ),
        (
            "BRANCH-HEALTH-PROBE-CACHE-ONLY-REMOTE-COMPONENT",
            build_resolution_health_probe_policy_constructor_params(
                ResolutionHealthProbePolicyConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    required_components: Some(BTreeSet::from([
                        HealthProbeComponent::PlaintextCas,
                        HealthProbeComponent::LedgerQuorum,
                    ])),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CacheOnlyDisallowsRemoteHealthComponent {
                component: HealthProbeComponent::LedgerQuorum,
            },
        ),
    ];
    let valid_cache = build_resolution_health_probe_policy_constructor_params(
        ResolutionHealthProbePolicyConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            ..Default::default()
        },
    );

    // Act & Assert
    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolutionHealthProbePolicy::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let policy = ResolutionHealthProbePolicy::try_new(valid_cache)
        .expect("BRANCH-HEALTH-PROBE-POLICY-VALID: cache_only local+ingest probes");
    assert_eq!(policy.operating_mode(), ResolutionOperatingMode::CacheOnly);
    assert_eq!(
        policy.required_components(),
        &BTreeSet::from([
            HealthProbeComponent::PlaintextCas,
            HealthProbeComponent::IngestEndpoint,
        ])
    );
    assert!(policy.probe_deadline_millis() >= MIN_HEALTH_PROBE_DEADLINE_MILLIS);
} // health_probe_policy_try_new_enforces_deadline_non_empty_and_cache_only_isolation
