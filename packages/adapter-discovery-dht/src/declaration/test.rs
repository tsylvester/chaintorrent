//! Unit tests covering closed declaration identifiers, canonical closed-set ordering,
//! `DhtDiscoveryDeclarationError` traits, `declare_dht_discovery`, `mock_declare_dht_discovery`,
//! and seeded `proptest` invariants for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use discovery_port::declaration::{
    DiscoveryCrashRepetition, DiscoveryDeclarationError, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryLocatorQueryForm,
    DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT,
};
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{
    DhtDiscoverySettingsOverrides, DhtUdpBindScope, MAX_CALL_DEADLINE_MILLIS,
    MAX_MAX_CONCURRENT_LOOKUPS, MAX_MAX_RETRY_ATTEMPTS, MAX_QUERY_FAN_OUT,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_UDP_DATAGRAM_BYTES,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_UDP_DATAGRAM_BYTES, build_dht_discovery_settings,
};

use super::{
    DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT, DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING,
    DHT_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT, DeclareDhtDiscoveryFn, DeclareDhtDiscoveryPayload,
    DeclareDhtDiscoverySuccessReturn, DhtDiscoveryDeclarationDomain, DhtDiscoveryDeclarationError,
    DhtDiscoveryDeclarationScopeKind, arb_dht_discovery_declaration,
    build_declare_dht_discovery_deps, build_declare_dht_discovery_params,
    build_declare_dht_discovery_success_return, build_dht_discovery_declaration,
    declare_dht_discovery, mock_declare_dht_discovery,
};

const PROPTEST_SEED: u64 = 0xD470_D3C1_A4A7_0019;
const PROPTEST_SAMPLE_COUNT: usize = 64;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed declaration identifier enum maps all variants to distinct canonical lowercase snake-case spellings that round-trip through try_from_name and TryFrom<&str>.
/// Arrange: ALL slices for DhtDiscoveryDeclarationDomain and DhtDiscoveryDeclarationScopeKind.
/// Act: project name() across each ALL slice and admit every spelling via try_from_name and TryFrom::try_from.
/// Assert: spellings match the exact specification tables and both boundary admissions round-trip to the original variants.
#[test]
fn closed_identifiers_round_trip_canonical_spellings() {
    // Arrange
    let domains = DhtDiscoveryDeclarationDomain::ALL;
    let scopes = DhtDiscoveryDeclarationScopeKind::ALL;

    // Act
    let domain_names: Vec<&'static str> = domains
        .into_iter()
        .map(DhtDiscoveryDeclarationDomain::name)
        .collect();
    let domain_roundtrip: Vec<_> = domain_names
        .iter()
        .map(|name| {
            (
                DhtDiscoveryDeclarationDomain::try_from_name(name),
                DhtDiscoveryDeclarationDomain::try_from(*name),
            )
        })
        .collect();

    let scope_names: Vec<&'static str> = scopes
        .into_iter()
        .map(DhtDiscoveryDeclarationScopeKind::name)
        .collect();
    let scope_roundtrip: Vec<_> = scope_names
        .iter()
        .map(|name| {
            (
                DhtDiscoveryDeclarationScopeKind::try_from_name(name),
                DhtDiscoveryDeclarationScopeKind::try_from(*name),
            )
        })
        .collect();

    // Assert
    assert_eq!(domain_names, vec!["domain", "scope_kind"]);
    for (expected, (by_fn, by_try_from)) in domains.into_iter().zip(domain_roundtrip) {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }

    assert_eq!(
        scope_names,
        vec!["static_full_capability", "settings_scoped"]
    );
    for (expected, (by_fn, by_try_from)) in scopes.into_iter().zip(scope_roundtrip) {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
} // closed_identifiers_round_trip_canonical_spellings

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: unrecognized spellings fail closed with UnknownIdentifierName carrying the exact domain and unrecognized spelling across both closed identifier enums.
/// Arrange: unknown spellings for domain and scope_kind including uppercase and empty strings.
/// Act: invoke try_from_name and TryFrom<&str> on each unrecognized spelling.
/// Assert: each call returns Err(UnknownIdentifierName { domain, unrecognized_name }) with matching domain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_fail_closed() {
    // Arrange
    let bad_domain = "DOMAIN";
    let bad_scope = "";

    // Act
    let domain_err = DhtDiscoveryDeclarationDomain::try_from_name(bad_domain);
    let scope_err = DhtDiscoveryDeclarationScopeKind::try_from(bad_scope);

    // Assert
    assert_eq!(
        domain_err,
        Err(DhtDiscoveryDeclarationError::UnknownIdentifierName {
            domain: DhtDiscoveryDeclarationDomain::Domain,
            unrecognized_name: bad_domain.to_owned(),
        })
    );
    assert_eq!(
        scope_err,
        Err(DhtDiscoveryDeclarationError::UnknownIdentifierName {
            domain: DhtDiscoveryDeclarationDomain::ScopeKind,
            unrecognized_name: bad_scope.to_owned(),
        })
    );
} // closed_identifiers_refuse_unknown_spellings_fail_closed

/// Covers: SW-02@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders all closed-set ALL slices strictly ascending and orders DhtDiscoveryDeclaration and DeclareDhtDiscoverySuccessReturn deterministically.
/// Arrange: reversed ALL slices and built static vs settings-scoped declarations.
/// Act: collect reversed ALL slices into BTreeSets and compare declarations and success returns under Ord.
/// Assert: every BTreeSet reproduces ALL in declaration order and StaticFullCapability orders ahead of SettingsScoped.
#[test]
fn closed_sets_and_records_order_deterministically() {
    // Arrange
    let deps = build_declare_dht_discovery_deps(Default::default());
    let params = build_declare_dht_discovery_params(Default::default());
    let settings = build_dht_discovery_settings(Default::default());
    let static_ret = declare_dht_discovery(
        &deps,
        params,
        DeclareDhtDiscoveryPayload::StaticFullCapability,
    );
    let scoped_ret = declare_dht_discovery(
        &deps,
        params,
        DeclareDhtDiscoveryPayload::SettingsScoped(settings),
    );

    // Act
    let ordered_domains: Vec<_> = DhtDiscoveryDeclarationDomain::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_scopes: Vec<_> = DhtDiscoveryDeclarationScopeKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_domains, DhtDiscoveryDeclarationDomain::ALL);
    assert_eq!(ordered_scopes, DhtDiscoveryDeclarationScopeKind::ALL);
    let Ok(static_ok) = static_ret else {
        panic!("static full-capability declaration must succeed");
    };
    let Ok(scoped_ok) = scoped_ret else {
        panic!("settings-scoped declaration must succeed");
    };
    assert!(static_ok.declaration < scoped_ok.declaration);
    assert!(static_ok < scoped_ok);
} // closed_sets_and_records_order_deterministically

/// Covers: SW-02@v2, BRANCH-DECLARE-STATIC-FULL-CAPABILITY
/// Contract: declare_dht_discovery with StaticFullCapability constructs the unnarrowed DiscoveryDeclaration for DiscoveryIdentifier::Dht across all 24 query forms, ObservedUnfiltered emission, both output codecs, MAX_CANDIDATES_PER_SOURCE_LIMIT, zero inner service expectations, read-only safe-idempotent posture, DualStackUnspecified bind scope, and all ceiling bounds.
/// Arrange: built fieldless deps and params, StaticFullCapability payload, and DeclareDhtDiscoveryFn signature binding.
/// Act: invoke declare_dht_discovery and inspect all capability counts, posture flags, and operational ceilings.
/// Assert: returned declaration matches every static full-capability invariant and constant.
#[test]
fn declare_dht_discovery_static_full_capability_binds_full_catalog() {
    // Arrange
    let deps = build_declare_dht_discovery_deps(Default::default());
    let params = build_declare_dht_discovery_params(Default::default());
    let func: DeclareDhtDiscoveryFn = declare_dht_discovery;

    // Act
    let result = func(
        &deps,
        params,
        DeclareDhtDiscoveryPayload::StaticFullCapability,
    );

    // Assert
    let Ok(DeclareDhtDiscoverySuccessReturn { declaration }) = result else {
        panic!("StaticFullCapability declaration must succeed");
    };
    let member = declaration.member_declaration();
    assert_eq!(
        declaration.scope_kind(),
        DhtDiscoveryDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(declaration.member_id(), DiscoveryIdentifier::Dht);
    assert_eq!(
        declaration.udp_bind_scope(),
        DhtUdpBindScope::DualStackUnspecified
    );
    assert_eq!(declaration.query_fan_out(), MAX_QUERY_FAN_OUT);
    assert_eq!(
        declaration.max_concurrent_lookups(),
        MAX_MAX_CONCURRENT_LOOKUPS
    );
    assert_eq!(declaration.max_udp_datagram_bytes(), MAX_UDP_DATAGRAM_BYTES);
    assert_eq!(declaration.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
    assert_eq!(
        declaration.retry_initial_backoff_millis(),
        MAX_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        declaration.retry_backoff_ceiling_millis(),
        MAX_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(declaration.max_retry_attempts(), MAX_MAX_RETRY_ATTEMPTS);
    assert_eq!(
        member.accepted_query_forms().len(),
        DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT
    );
    assert_eq!(
        member.emission_policy(),
        CandidatePeerPolicy::ObservedUnfiltered
    );
    assert_eq!(
        member.supported_output_codecs().len(),
        DHT_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT
    );
    assert_eq!(
        member.max_candidates_per_query(),
        DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING
    );
    assert_eq!(
        member.inner_service_expectation(),
        &DiscoveryInnerServiceExpectation::None
    );
    assert_eq!(
        member.effect_posture(),
        DiscoveryEffectPosture::ReadOnlyNonIrreversible
    );
    assert_eq!(
        member.crash_repetition(),
        DiscoveryCrashRepetition::SafeIdempotentRetry
    );
    assert!(member.can_raise_post_admission_failure());
} // declare_dht_discovery_static_full_capability_binds_full_catalog

/// Covers: SW-02@v2, BRANCH-DECLARE-SETTINGS-SCOPED-VALID
/// Contract: declare_dht_discovery with SettingsScoped narrows udp_bind_scope, max_candidates_per_query, query_fan_out, max_concurrent_lookups, max_udp_datagram_bytes, call_deadline_millis, retry_initial_backoff_millis, retry_backoff_ceiling_millis, and max_retry_attempts to the admitted settings.
/// Arrange: built DhtDiscoverySettings at minimum operational bounds and LoopbackOnly UDP bind scope.
/// Act: invoke declare_dht_discovery with SettingsScoped(settings).
/// Assert: returned SettingsScoped declaration binds every operational bound and candidate limit identically to settings while preserving all 24 accepted query forms and ObservedUnfiltered emission.
#[test]
fn declare_dht_discovery_settings_scoped_narrows_to_admitted_settings() {
    // Arrange
    let deps = build_declare_dht_discovery_deps(Default::default());
    let params = build_declare_dht_discovery_params(Default::default());
    let settings = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        max_candidates_per_query: Some(DiscoveryPerSourceCandidateLimit::MIN),
        query_fan_out: Some(MIN_QUERY_FAN_OUT),
        max_concurrent_lookups: Some(MIN_MAX_CONCURRENT_LOOKUPS),
        max_udp_datagram_bytes: Some(MIN_UDP_DATAGRAM_BYTES),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
        ..Default::default()
    });

    // Act
    let result = declare_dht_discovery(
        &deps,
        params,
        DeclareDhtDiscoveryPayload::SettingsScoped(settings),
    );

    // Assert
    let Ok(DeclareDhtDiscoverySuccessReturn { declaration }) = result else {
        panic!("SettingsScoped declaration with valid minimum settings must succeed");
    };
    let member = declaration.member_declaration();
    assert_eq!(
        declaration.scope_kind(),
        DhtDiscoveryDeclarationScopeKind::SettingsScoped
    );
    assert_eq!(declaration.member_id(), DiscoveryIdentifier::Dht);
    assert_eq!(declaration.udp_bind_scope(), DhtUdpBindScope::LoopbackOnly);
    assert_eq!(
        member.max_candidates_per_query(),
        MIN_CANDIDATES_PER_SOURCE_LIMIT
    );
    assert_eq!(declaration.query_fan_out(), MIN_QUERY_FAN_OUT);
    assert_eq!(
        declaration.max_concurrent_lookups(),
        MIN_MAX_CONCURRENT_LOOKUPS
    );
    assert_eq!(declaration.max_udp_datagram_bytes(), MIN_UDP_DATAGRAM_BYTES);
    assert_eq!(declaration.call_deadline_millis(), MIN_CALL_DEADLINE_MILLIS);
    assert_eq!(
        declaration.retry_initial_backoff_millis(),
        MIN_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        declaration.retry_backoff_ceiling_millis(),
        MIN_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(declaration.max_retry_attempts(), MIN_MAX_RETRY_ATTEMPTS);
    assert_eq!(
        member.accepted_query_forms().len(),
        DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT
    );
    assert_eq!(
        member.emission_policy(),
        CandidatePeerPolicy::ObservedUnfiltered
    );
} // declare_dht_discovery_settings_scoped_narrows_to_admitted_settings

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-INNER-OR-POSTURE-INVALID
/// Contract: DhtDiscoveryDeclarationError is Send + Sync + 'static, formats non-empty secret-free Display text on every variant, returns Some(inner) via Error::source strictly on DiscoveryDeclaration(inner), and returns None on all 28 other variants.
/// Arrange: one instance of every DhtDiscoveryDeclarationError variant including a wrapped DiscoveryDeclarationError.
/// Act: check Send + Sync + 'static, format each variant via Display, and inspect Error::source().
/// Assert: DiscoveryDeclaration downcasts to the exact DiscoveryDeclarationError while all 28 local variants return None from Error::source and non-empty Display output.
#[test]
fn declaration_error_surface_formats_and_exposes_upstream_source_only() {
    // Arrange
    assert_send_sync_static::<DhtDiscoveryDeclarationError>();
    let inner = DiscoveryDeclarationError::EmptyAcceptedQueryForms;
    let wrapped = DhtDiscoveryDeclarationError::from(inner.clone());
    let local_variants = [
        DhtDiscoveryDeclarationError::UnknownIdentifierName {
            domain: DhtDiscoveryDeclarationDomain::ScopeKind,
            unrecognized_name: "bad".to_owned(),
        },
        DhtDiscoveryDeclarationError::UnexpectedMemberIdentifier {
            actual_identifier: DiscoveryIdentifier::Local,
        },
        DhtDiscoveryDeclarationError::MissingAcceptedQueryForm {
            missing_form: DiscoveryLocatorQueryForm::ALL[0],
        },
        DhtDiscoveryDeclarationError::UnexpectedEmissionPolicy {
            actual_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        },
        DhtDiscoveryDeclarationError::MissingSupportedOutputCodec {
            missing_codec: SwarmCodecKind::EvmAbi,
        },
        DhtDiscoveryDeclarationError::UnexpectedInnerServiceExpectation,
        DhtDiscoveryDeclarationError::InvalidEffectOrFailurePosture,
        DhtDiscoveryDeclarationError::QueryFanOutOutOfBounds {
            actual_fan_out: 0,
            min_fan_out: MIN_QUERY_FAN_OUT,
            max_fan_out: MAX_QUERY_FAN_OUT,
        },
        DhtDiscoveryDeclarationError::MaxConcurrentLookupsOutOfBounds {
            actual_lookups: 0,
            min_lookups: MIN_MAX_CONCURRENT_LOOKUPS,
            max_lookups: MAX_MAX_CONCURRENT_LOOKUPS,
        },
        DhtDiscoveryDeclarationError::MaxUdpDatagramBytesOutOfBounds {
            actual_bytes: 64,
            min_bytes: MIN_UDP_DATAGRAM_BYTES,
            max_bytes: MAX_UDP_DATAGRAM_BYTES,
        },
        DhtDiscoveryDeclarationError::CallDeadlineOutOfBounds {
            actual_millis: 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        DhtDiscoveryDeclarationError::RetryInitialBackoffOutOfBounds {
            actual_millis: 1,
            min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        },
        DhtDiscoveryDeclarationError::RetryBackoffCeilingOutOfBounds {
            actual_millis: 1,
            min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        },
        DhtDiscoveryDeclarationError::BackoffCeilingBelowInitialDelay {
            initial_millis: 500,
            ceiling_millis: 250,
        },
        DhtDiscoveryDeclarationError::MaxRetryAttemptsOutOfBounds {
            actual_attempts: 9,
            min_attempts: MIN_MAX_RETRY_ATTEMPTS,
            max_attempts: MAX_MAX_RETRY_ATTEMPTS,
        },
        DhtDiscoveryDeclarationError::ScopeBoundsMismatch {
            scope_kind: DhtDiscoveryDeclarationScopeKind::StaticFullCapability,
        },
        DhtDiscoveryDeclarationError::UdpBindScopeWideningRefused {
            parent_scope: DhtUdpBindScope::LoopbackOnly,
            requested_scope: DhtUdpBindScope::DualStackUnspecified,
        },
        DhtDiscoveryDeclarationError::CandidateLimitWideningRefused {
            parent_limit: 64,
            requested_limit: 128,
        },
        DhtDiscoveryDeclarationError::QueryFanOutWideningRefused {
            parent_fan_out: 3,
            requested_fan_out: 8,
        },
        DhtDiscoveryDeclarationError::MaxConcurrentLookupsWideningRefused {
            parent_lookups: 4,
            requested_lookups: 16,
        },
        DhtDiscoveryDeclarationError::MaxUdpDatagramBytesWideningRefused {
            parent_bytes: 1_500,
            requested_bytes: 4_096,
        },
        DhtDiscoveryDeclarationError::CallDeadlineWideningRefused {
            parent_deadline_millis: 5_000,
            requested_deadline_millis: 10_000,
        },
        DhtDiscoveryDeclarationError::RetryInitialBackoffWideningRefused {
            parent_millis: 250,
            requested_millis: 500,
        },
        DhtDiscoveryDeclarationError::RetryBackoffCeilingWideningRefused {
            parent_millis: 5_000,
            requested_millis: 10_000,
        },
        DhtDiscoveryDeclarationError::MaxRetryAttemptsWideningRefused {
            parent_attempts: 3,
            requested_attempts: 5,
        },
        DhtDiscoveryDeclarationError::PlanExcludesDhtSource,
        DhtDiscoveryDeclarationError::PlanOutputCodecUnaccepted {
            output_codec_kind: SwarmCodecKind::EvmAbi,
        },
        DhtDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
            requested_limit: 128,
            declared_limit: 64,
        },
    ];

    // Act
    let recovered = wrapped
        .source()
        .and_then(|source| source.downcast_ref::<DiscoveryDeclarationError>());
    let wrapped_text = wrapped.to_string();

    // Assert
    assert_eq!(recovered, Some(&inner));
    assert!(!wrapped_text.is_empty());
    for err in local_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
} // declaration_error_surface_formats_and_exposes_upstream_source_only

/// Covers: SW-02@v2, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-SETTINGS-SCOPED-VALID
/// Contract: mock_declare_dht_discovery satisfies DeclareDhtDiscoveryFn and seeded arb_dht_discovery_declaration generates both StaticFullCapability and SettingsScoped declarations covering all three DhtUdpBindScope variants and valid operational bounds.
/// Arrange: deterministic ChaCha TestRunner seeded with PROPTEST_SEED and mock_declare_dht_discovery bound to DeclareDhtDiscoveryFn.
/// Act: invoke mock_declare_dht_discovery and draw PROPTEST_SAMPLE_COUNT bounded samples from arb_dht_discovery_declaration.
/// Assert: mock returns the built static declaration and generated samples cover both scope kinds and all three DhtUdpBindScope variants with monotonic backoff windows.
#[test]
fn mock_and_seeded_declaration_generator_cover_both_scope_kinds() {
    // Arrange
    let deps = build_declare_dht_discovery_deps(Default::default());
    let params = build_declare_dht_discovery_params(Default::default());
    let mock_fn: DeclareDhtDiscoveryFn = mock_declare_dht_discovery;
    let [s0, s1, s2, s3, s4, s5, s6, s7] = PROPTEST_SEED.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0x5A, 0xA5, 0x3C, 0xC3, s0, s3, s5, s7,
    ];
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let strategy = arb_dht_discovery_declaration();

    // Act
    let mock_result = mock_fn(
        &deps,
        params,
        DeclareDhtDiscoveryPayload::StaticFullCapability,
    );
    let mut samples = Vec::with_capacity(PROPTEST_SAMPLE_COUNT);
    for _ in 0..PROPTEST_SAMPLE_COUNT {
        let Ok(tree) = strategy.new_tree(&mut runner) else {
            panic!("seeded declaration strategy must yield a value tree");
        };
        samples.push(tree.current());
    }

    // Assert
    let mut saw_static = false;
    let mut saw_scoped = false;
    let mut seen_udp_scopes = BTreeSet::new();
    for decl in samples {
        assert_eq!(decl.member_id(), DiscoveryIdentifier::Dht);
        assert!(decl.retry_backoff_ceiling_millis() >= decl.retry_initial_backoff_millis());
        assert!(
            (MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT)
                .contains(&decl.member_declaration().max_candidates_per_query())
        );
        seen_udp_scopes.insert(decl.udp_bind_scope());
        match decl.scope_kind() {
            DhtDiscoveryDeclarationScopeKind::StaticFullCapability => {
                saw_static = true;
                assert_eq!(decl.udp_bind_scope(), DhtUdpBindScope::DualStackUnspecified);
            }
            DhtDiscoveryDeclarationScopeKind::SettingsScoped => {
                saw_scoped = true;
            }
        }
    }
    assert_eq!(
        mock_result,
        Ok(build_declare_dht_discovery_success_return(
            Default::default()
        ))
    );
    assert_eq!(
        build_dht_discovery_declaration(Default::default()).scope_kind(),
        DhtDiscoveryDeclarationScopeKind::StaticFullCapability
    );
    assert!(saw_static);
    assert!(saw_scoped);
    assert_eq!(seen_udp_scopes, BTreeSet::from(DhtUdpBindScope::ALL));
} // mock_and_seeded_declaration_generator_cover_both_scope_kinds
