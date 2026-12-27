//! Unit tests covering closed declaration identifiers, canonical closed-set ordering,
//! `LocalDiscoveryDeclarationError` traits, `declare_local_discovery`,
//! `mock_declare_local_discovery`, and seeded `proptest` invariants for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use discovery_port::declaration::{
    DiscoveryCrashRepetition, DiscoveryDeclarationError, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryLocatorQueryForm,
    DiscoveryPerSourceCandidateLimitOverrides, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    build_discovery_per_source_candidate_limit,
};
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{
    LocalDiscoverySettingsOverrides, LocalInterfaceScope, MAX_CALL_DEADLINE_MILLIS,
    MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, build_local_discovery_settings,
};

use super::{
    DeclareLocalDiscoveryFn, DeclareLocalDiscoveryPayload, DeclareLocalDiscoverySuccessReturn,
    LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT, LOCAL_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING,
    LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT, LocalDiscoveryDeclarationDomain,
    LocalDiscoveryDeclarationError, LocalDiscoveryDeclarationScopeKind,
    arb_local_discovery_declaration, build_declare_local_discovery_deps,
    build_declare_local_discovery_params, build_declare_local_discovery_success_return,
    build_local_discovery_declaration, declare_local_discovery, mock_declare_local_discovery,
};

const PROPTEST_SEED: u64 = 0xD3C1_A4A7_10CA_0017;
const PROPTEST_SAMPLE_COUNT: usize = 48;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed declaration identifier enum maps all variants to distinct canonical lowercase snake-case spellings that round-trip through try_from_name and TryFrom<&str>.
/// Arrange: ALL slices for LocalDiscoveryDeclarationDomain and LocalDiscoveryDeclarationScopeKind.
/// Act: project name() across each ALL slice and admit every spelling via try_from_name and TryFrom::try_from.
/// Assert: spellings match the exact specification tables and both boundary admissions round-trip to the original variants.
#[test]
fn closed_identifiers_round_trip_canonical_spellings() {
    // Arrange
    let domains = LocalDiscoveryDeclarationDomain::ALL;
    let scopes = LocalDiscoveryDeclarationScopeKind::ALL;

    // Act
    let domain_names: Vec<&'static str> = domains
        .into_iter()
        .map(LocalDiscoveryDeclarationDomain::name)
        .collect();
    let domain_roundtrip: Vec<_> = domain_names
        .iter()
        .map(|name| {
            (
                LocalDiscoveryDeclarationDomain::try_from_name(name),
                LocalDiscoveryDeclarationDomain::try_from(*name),
            )
        })
        .collect();

    let scope_names: Vec<&'static str> = scopes
        .into_iter()
        .map(LocalDiscoveryDeclarationScopeKind::name)
        .collect();
    let scope_roundtrip: Vec<_> = scope_names
        .iter()
        .map(|name| {
            (
                LocalDiscoveryDeclarationScopeKind::try_from_name(name),
                LocalDiscoveryDeclarationScopeKind::try_from(*name),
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
    let domain_err = LocalDiscoveryDeclarationDomain::try_from_name(bad_domain);
    let scope_err = LocalDiscoveryDeclarationScopeKind::try_from(bad_scope);

    // Assert
    assert_eq!(
        domain_err,
        Err(LocalDiscoveryDeclarationError::UnknownIdentifierName {
            domain: LocalDiscoveryDeclarationDomain::Domain,
            unrecognized_name: bad_domain.to_owned(),
        })
    );
    assert_eq!(
        scope_err,
        Err(LocalDiscoveryDeclarationError::UnknownIdentifierName {
            domain: LocalDiscoveryDeclarationDomain::ScopeKind,
            unrecognized_name: bad_scope.to_owned(),
        })
    );
} // closed_identifiers_refuse_unknown_spellings_fail_closed

/// Covers: SW-02@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders all closed-set ALL slices strictly ascending and orders LocalDiscoveryDeclaration and DeclareLocalDiscoverySuccessReturn deterministically.
/// Arrange: reversed ALL slices and built static vs settings-scoped declarations.
/// Act: collect reversed ALL slices into BTreeSets and compare declarations and success returns under Ord.
/// Assert: every BTreeSet reproduces ALL in declaration order and StaticFullCapability orders ahead of SettingsScoped.
#[test]
fn closed_sets_and_records_order_deterministically() {
    // Arrange
    let deps = build_declare_local_discovery_deps(Default::default());
    let params = build_declare_local_discovery_params(Default::default());
    let settings = build_local_discovery_settings(Default::default());
    let static_ret = declare_local_discovery(
        &deps,
        params,
        DeclareLocalDiscoveryPayload::StaticFullCapability,
    );
    let scoped_ret = declare_local_discovery(
        &deps,
        params,
        DeclareLocalDiscoveryPayload::SettingsScoped(settings),
    );

    // Act
    let ordered_domains: Vec<_> = LocalDiscoveryDeclarationDomain::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_scopes: Vec<_> = LocalDiscoveryDeclarationScopeKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_domains, LocalDiscoveryDeclarationDomain::ALL);
    assert_eq!(ordered_scopes, LocalDiscoveryDeclarationScopeKind::ALL);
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
/// Contract: declare_local_discovery with StaticFullCapability constructs the unnarrowed DiscoveryDeclaration for Local across all 24 query forms, ObservedUnfiltered emission, both output codecs, 256 candidates per query, DiscoveryInnerServiceExpectation::None, ReadOnlyNonIrreversible, SafeIdempotentRetry, post-admission failure true, AllLocalInterfaces, and all ceiling bounds.
/// Arrange: built fieldless deps and params, StaticFullCapability payload, and DeclareLocalDiscoveryFn signature binding.
/// Act: invoke declare_local_discovery and inspect all capability counts, posture flags, and operational ceilings.
/// Assert: returned declaration matches every static full-capability invariant and constant.
#[test]
fn declare_local_discovery_static_full_capability_binds_full_catalog() {
    // Arrange
    let deps = build_declare_local_discovery_deps(Default::default());
    let params = build_declare_local_discovery_params(Default::default());
    let func: DeclareLocalDiscoveryFn = declare_local_discovery;

    // Act
    let result = func(
        &deps,
        params,
        DeclareLocalDiscoveryPayload::StaticFullCapability,
    );

    // Assert
    let Ok(DeclareLocalDiscoverySuccessReturn { declaration }) = result else {
        panic!("StaticFullCapability declaration must succeed");
    };
    let member = declaration.member_declaration();
    assert_eq!(
        declaration.scope_kind(),
        LocalDiscoveryDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(declaration.member_id(), DiscoveryIdentifier::Local);
    assert_eq!(
        declaration.interface_scope(),
        LocalInterfaceScope::AllLocalInterfaces
    );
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
        LOCAL_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT
    );
    assert_eq!(
        member.supported_output_codecs().len(),
        LOCAL_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT
    );
    assert_eq!(
        member.max_candidates_per_query(),
        LOCAL_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING
    );
    assert_eq!(
        member.emission_policy(),
        CandidatePeerPolicy::ObservedUnfiltered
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
    for form in DiscoveryLocatorQueryForm::ALL {
        assert!(declaration.accepts_query_form(form));
    }
} // declare_local_discovery_static_full_capability_binds_full_catalog

/// Covers: SW-02@v2, BRANCH-DECLARE-SETTINGS-SCOPED-VALID
/// Contract: declare_local_discovery with SettingsScoped(settings) monotonically narrows interface_scope, max_candidates_per_query, call_deadline_millis, retry_initial_backoff_millis, retry_backoff_ceiling_millis, and max_retry_attempts to settings.
/// Arrange: built LocalDiscoverySettings with LoopbackOnly, 16 candidates, and minimum deadline/backoff/retry bounds.
/// Act: invoke declare_local_discovery with SettingsScoped(settings).
/// Assert: returns SettingsScoped declaration whose member_declaration and operational fields match settings exactly.
#[test]
fn declare_local_discovery_settings_scoped_narrows_to_admitted_settings() {
    // Arrange
    let deps = build_declare_local_discovery_deps(Default::default());
    let params = build_declare_local_discovery_params(Default::default());
    let settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        schema_version: None,
        interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(16) },
        )),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
    });

    // Act
    let result = declare_local_discovery(
        &deps,
        params,
        DeclareLocalDiscoveryPayload::SettingsScoped(settings),
    );

    // Assert
    let Ok(DeclareLocalDiscoverySuccessReturn { declaration }) = result else {
        panic!("SettingsScoped declaration must succeed");
    };
    assert_eq!(
        declaration.scope_kind(),
        LocalDiscoveryDeclarationScopeKind::SettingsScoped
    );
    assert_eq!(declaration.member_id(), DiscoveryIdentifier::Local);
    assert_eq!(
        declaration.interface_scope(),
        LocalInterfaceScope::LoopbackOnly
    );
    assert_eq!(
        declaration.member_declaration().max_candidates_per_query(),
        16
    );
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
} // declare_local_discovery_settings_scoped_narrows_to_admitted_settings

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-INNER-OR-POSTURE-INVALID
/// Contract: LocalDiscoveryDeclarationError is Send + Sync + 'static, formats non-empty secret-free Display text on every variant, returns Some(inner) via Error::source strictly on DiscoveryDeclaration(inner), and returns None on all other 22 variants.
/// Arrange: one instance of every LocalDiscoveryDeclarationError variant including a wrapped DiscoveryDeclarationError.
/// Act: check Send + Sync + 'static, format each variant via Display, and inspect Error::source().
/// Assert: DiscoveryDeclaration downcasts to the exact DiscoveryDeclarationError while all 22 other variants return None from Error::source and non-empty Display output.
#[test]
fn declaration_error_surface_formats_and_exposes_upstream_source_only() {
    // Arrange
    assert_send_sync_static::<LocalDiscoveryDeclarationError>();
    let inner = DiscoveryDeclarationError::EmptyAcceptedQueryForms;
    let wrapped = LocalDiscoveryDeclarationError::from(inner.clone());
    let local_variants = [
        LocalDiscoveryDeclarationError::UnknownIdentifierName {
            domain: LocalDiscoveryDeclarationDomain::ScopeKind,
            unrecognized_name: "bad".to_owned(),
        },
        LocalDiscoveryDeclarationError::UnexpectedMemberIdentifier {
            actual_identifier: DiscoveryIdentifier::Dht,
        },
        LocalDiscoveryDeclarationError::MissingAcceptedQueryForm {
            missing_form: DiscoveryLocatorQueryForm::ALL[0],
        },
        LocalDiscoveryDeclarationError::UnexpectedEmissionPolicy {
            actual_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
        },
        LocalDiscoveryDeclarationError::MissingSupportedOutputCodec {
            missing_codec: SwarmCodecKind::EvmAbi,
        },
        LocalDiscoveryDeclarationError::UnexpectedInnerServiceExpectation,
        LocalDiscoveryDeclarationError::InvalidEffectOrFailurePosture,
        LocalDiscoveryDeclarationError::CallDeadlineOutOfBounds {
            actual_millis: 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        LocalDiscoveryDeclarationError::RetryInitialBackoffOutOfBounds {
            actual_millis: 1,
            min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        },
        LocalDiscoveryDeclarationError::RetryBackoffCeilingOutOfBounds {
            actual_millis: 1,
            min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        },
        LocalDiscoveryDeclarationError::BackoffCeilingBelowInitialDelay {
            initial_millis: 500,
            ceiling_millis: 200,
        },
        LocalDiscoveryDeclarationError::MaxRetryAttemptsOutOfBounds {
            actual_attempts: 9,
            min_attempts: MIN_MAX_RETRY_ATTEMPTS,
            max_attempts: MAX_MAX_RETRY_ATTEMPTS,
        },
        LocalDiscoveryDeclarationError::ScopeBoundsMismatch {
            scope_kind: LocalDiscoveryDeclarationScopeKind::StaticFullCapability,
        },
        LocalDiscoveryDeclarationError::InterfaceScopeWideningRefused {
            parent_scope: LocalInterfaceScope::LoopbackOnly,
            requested_scope: LocalInterfaceScope::AllLocalInterfaces,
        },
        LocalDiscoveryDeclarationError::CandidateLimitWideningRefused {
            parent_limit: 16,
            requested_limit: 64,
        },
        LocalDiscoveryDeclarationError::CallDeadlineWideningRefused {
            parent_deadline_millis: 1_000,
            requested_deadline_millis: 2_000,
        },
        LocalDiscoveryDeclarationError::RetryInitialBackoffWideningRefused {
            parent_millis: 100,
            requested_millis: 200,
        },
        LocalDiscoveryDeclarationError::RetryBackoffCeilingWideningRefused {
            parent_millis: 500,
            requested_millis: 1_000,
        },
        LocalDiscoveryDeclarationError::MaxRetryAttemptsWideningRefused {
            parent_attempts: 1,
            requested_attempts: 3,
        },
        LocalDiscoveryDeclarationError::PlanExcludesLocalSource,
        LocalDiscoveryDeclarationError::PlanOutputCodecUnaccepted {
            output_codec_kind: SwarmCodecKind::EvmAbi,
        },
        LocalDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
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
/// Contract: mock_declare_local_discovery satisfies DeclareLocalDiscoveryFn and seeded arb_local_discovery_declaration generates both StaticFullCapability and SettingsScoped declarations across all three LocalInterfaceScope variants.
/// Arrange: deterministic ChaCha TestRunner seeded with PROPTEST_SEED and mock_declare_local_discovery bound to DeclareLocalDiscoveryFn.
/// Act: invoke mock_declare_local_discovery and draw PROPTEST_SAMPLE_COUNT bounded samples from arb_local_discovery_declaration.
/// Assert: mock returns the built static declaration and generated samples cover both scope kinds and all three LocalInterfaceScope variants with valid bounds.
#[test]
fn mock_and_seeded_declaration_generator_cover_scopes_and_interfaces() {
    // Arrange
    let deps = build_declare_local_discovery_deps(Default::default());
    let params = build_declare_local_discovery_params(Default::default());
    let mock_fn: DeclareLocalDiscoveryFn = mock_declare_local_discovery;
    let [s0, s1, s2, s3, s4, s5, s6, s7] = PROPTEST_SEED.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0x5A, 0xA5, 0x3C, 0xC3, s0, s3, s5, s7,
    ];
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let strategy = arb_local_discovery_declaration();

    // Act
    let mock_result = mock_fn(
        &deps,
        params,
        DeclareLocalDiscoveryPayload::StaticFullCapability,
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
    let mut seen_interfaces = BTreeSet::new();
    for decl in samples {
        assert_eq!(decl.member_id(), DiscoveryIdentifier::Local);
        assert!(decl.retry_backoff_ceiling_millis() >= decl.retry_initial_backoff_millis());
        seen_interfaces.insert(decl.interface_scope());
        match decl.scope_kind() {
            LocalDiscoveryDeclarationScopeKind::StaticFullCapability => {
                saw_static = true;
                assert_eq!(
                    decl.member_declaration().max_candidates_per_query(),
                    MAX_CANDIDATES_PER_SOURCE_LIMIT
                );
            }
            LocalDiscoveryDeclarationScopeKind::SettingsScoped => {
                saw_scoped = true;
            }
        }
    }
    assert_eq!(
        mock_result,
        Ok(build_declare_local_discovery_success_return(
            Default::default()
        ))
    );
    assert_eq!(
        build_local_discovery_declaration(Default::default()).scope_kind(),
        LocalDiscoveryDeclarationScopeKind::StaticFullCapability
    );
    assert!(saw_static);
    assert!(saw_scoped);
    assert_eq!(
        seen_interfaces,
        LocalInterfaceScope::ALL.iter().copied().collect()
    );
} // mock_and_seeded_declaration_generator_cover_scopes_and_interfaces
