//! Unit tests covering closed-set ordering and spellings, service-mode projection, state accessors, secret-free `Debug`, and `Send + Sync` bounds in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    ClaimVerifierIdentifier, VoucherDeduplicationIdentityConstructorParamsOverrides,
    build_voucher_deduplication_identity,
};

use super::interface::{
    ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierPortContractError,
    ClaimVerifierPortContractSection, ClaimVerifierPortLifecycleOutcome,
    ClaimVerifierPortSubstitute, ClaimVerifierSubstituteConfigError, ClaimVerifierSubstituteError,
    ClaimVerifierSubstituteServiceMode, SUBSTITUTE_SIGNING_SECRET_BYTES,
};
use super::mock::{
    ClaimVerifierPortContractDepsOverrides, ClaimVerifierPortSubstituteConstructorParamsOverrides,
    ClaimVerifierPortSubstituteOverrides, SubstituteRegisteredKeyOverrides,
    build_claim_verifier_port_contract_deps, build_claim_verifier_port_substitute,
    build_claim_verifier_port_substitute_constructor_params, build_substitute_registered_key,
};

/// Covers: PC-03, PC-07@v2, XA-11@v2, BRANCH-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: ALL arrays for ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierSubstituteServiceMode, ClaimVerifierPortContractSection, and ClaimVerifierPortLifecycleOutcome are strictly ascending under Ord and name() returns distinct declared snake-case spellings.
/// Arrange: ALL arrays of all four closed identifiers inserted in reverse order into BTreeSets.
/// Act: compare adjacent pairs, collect BTreeSet iteration order, and collect name() spellings.
/// Assert: every adjacent pair is strictly ascending, every BTreeSet matches ALL, and every name() list matches its declared static spellings.
#[test]
fn closed_set_identifiers_match_all_order_and_canonical_spellings() {
    // Arrange
    let refusal_all = ClaimVerifierOuterEdgeRefusalKind::ALL;
    let mode_all = ClaimVerifierSubstituteServiceMode::ALL;
    let section_all = ClaimVerifierPortContractSection::ALL;
    let outcome_all = ClaimVerifierPortLifecycleOutcome::ALL;

    // Act
    let refusal_ord: Vec<_> = refusal_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mode_ord: Vec<_> = mode_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let section_ord: Vec<_> = section_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let outcome_ord: Vec<_> = outcome_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(refusal_all.windows(2).all(|w| w[0] < w[1]));
    assert!(mode_all.windows(2).all(|w| w[0] < w[1]));
    assert!(section_all.windows(2).all(|w| w[0] < w[1]));
    assert!(outcome_all.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(refusal_ord.as_slice(), &refusal_all);
    assert_eq!(mode_ord.as_slice(), &mode_all);
    assert_eq!(section_ord.as_slice(), &section_all);
    assert_eq!(outcome_ord.as_slice(), &outcome_all);
    assert_eq!(
        refusal_all.map(ClaimVerifierOuterEdgeRefusalKind::name),
        [
            "transport_timeout",
            "endpoint_unavailable",
            "rate_limited",
            "tls_handshake_refused",
        ]
    );
    assert_eq!(
        mode_all.map(ClaimVerifierSubstituteServiceMode::name),
        [
            "healthy",
            "transport_timeout",
            "endpoint_unavailable",
            "rate_limited",
            "tls_handshake_refused",
        ]
    );
    assert_eq!(
        section_all.map(ClaimVerifierPortContractSection::name),
        [
            "consumer_contract",
            "key_query",
            "round_trip",
            "key_lifecycle",
            "outer_edge_refusal",
        ]
    );
    assert_eq!(
        outcome_all.map(ClaimVerifierPortLifecycleOutcome::name),
        ["admitted", "refused_value"]
    );
} // closed_set_identifiers_match_all_order_and_canonical_spellings

/// Covers: XA-11@v2, BRANCH-SERVICE-MODE-REFUSAL-PROJECTION
/// Contract: outer_edge_refusal maps Healthy to None and the four refusal modes bijectively with from_outer_edge_refusal.
/// Arrange: Healthy plus all four ClaimVerifierOuterEdgeRefusalKind variants.
/// Act: evaluate outer_edge_refusal on Healthy and round-trip every refusal kind through from_outer_edge_refusal and outer_edge_refusal.
/// Assert: Healthy maps to None and every refusal kind round-trips identically to Some(refusal_kind).
#[test]
fn service_mode_projects_outer_edge_refusal_bijectively() {
    // Arrange
    let healthy = ClaimVerifierSubstituteServiceMode::Healthy;
    let kinds = ClaimVerifierOuterEdgeRefusalKind::ALL;

    // Act
    let healthy_proj = healthy.outer_edge_refusal();
    let round_tripped: Vec<Option<ClaimVerifierOuterEdgeRefusalKind>> = kinds
        .into_iter()
        .map(|kind| {
            ClaimVerifierSubstituteServiceMode::from_outer_edge_refusal(kind).outer_edge_refusal()
        })
        .collect();

    // Assert
    assert_eq!(healthy_proj, None);
    assert_eq!(
        round_tripped,
        kinds.into_iter().map(Some).collect::<Vec<_>>()
    );
} // service_mode_projects_outer_edge_refusal_bijectively

/// Covers: PC-06@v3, PC-07@v2, XA-11@v2, X33@v2, BRANCH-SUBSTITUTE-STATE-ACCESSORS-AND-DEBUG
/// Contract: substitute state accessors read and mutate service_mode, spent_vouchers, and issued_voucher_count synchronously, and Debug on ClaimVerifierPortSubstitute and ClaimVerifierPortContractDeps renders metadata only without secret bytes.
/// Arrange: a substitute carrying a sentinel 32-byte signing_secret marker and default ClaimVerifierPortContractDeps.
/// Act: inspect declaration, initial service_mode, mutate service_mode, mark a deduplication identity spent, inspect issued_voucher_count, and format Debug on both structs.
/// Assert: accessors reflect exact updates and Debug outputs contain member/mode/counts while omitting the signing secret sentinel.
#[test]
fn substitute_accessors_and_debug_render_metadata_without_secrets() {
    // Arrange
    let secret_marker = *b"TOP_SECRET_SIGNING_KEY_MARKER_32";
    let key_with_sentinel = build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        signing_secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: SUBSTITUTE_SIGNING_SECRET_BYTES,
                }),
                secret_bytes: Some(secret_marker.to_vec()),
            },
        )),
        ..Default::default()
    });
    let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides {
        constructor_params: Some(build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                registered_keys: Some(vec![key_with_sentinel]),
                ..Default::default()
            },
        )),
    });
    let dedup = build_voucher_deduplication_identity(
        VoucherDeduplicationIdentityConstructorParamsOverrides::default(),
    );
    let contract_deps =
        build_claim_verifier_port_contract_deps(ClaimVerifierPortContractDepsOverrides::default());

    // Act
    let initial_mode = sub.service_mode();
    let initially_spent = sub.is_voucher_spent(&dedup);
    sub.set_service_mode(ClaimVerifierSubstituteServiceMode::RateLimited);
    sub.mark_voucher_spent(dedup.clone());
    let updated_mode = sub.service_mode();
    let now_spent = sub.is_voucher_spent(&dedup);
    let issued_count = sub.issued_voucher_count();
    let sub_debug = format!("{sub:?}");
    let deps_debug = format!("{contract_deps:?}");

    // Assert
    assert_eq!(
        sub.declaration().member_id(),
        ClaimVerifierIdentifier::Attestor
    );
    assert_eq!(initial_mode, ClaimVerifierSubstituteServiceMode::Healthy);
    assert!(!initially_spent);
    assert_eq!(
        updated_mode,
        ClaimVerifierSubstituteServiceMode::RateLimited
    );
    assert!(now_spent);
    assert_eq!(issued_count, 0);
    assert!(sub_debug.contains("ClaimVerifierPortSubstitute"));
    assert!(sub_debug.contains("RateLimited"));
    assert!(sub_debug.contains("registered_key_count: 1"));
    assert!(sub_debug.contains("spent_voucher_count: 1"));
    assert!(!sub_debug.contains("TOP_SECRET_SIGNING_KEY_MARKER_32"));
    assert!(deps_debug.contains("ClaimVerifierPortContractDeps"));
    assert!(deps_debug.contains("TransportTimeout"));
    assert!(deps_debug.contains("TlsHandshakeRefused"));
} // substitute_accessors_and_debug_render_metadata_without_secrets

/// Covers: PC-03, PC-06@v3, PC-07@v2, XA-11@v2, X33@v2, BRANCH-SUBSTITUTE-NEW-VALID
/// Contract: ClaimVerifierPortSubstitute is Send + Sync and ClaimVerifierSubstituteConfigError, ClaimVerifierSubstituteError, and ClaimVerifierPortContractError are Send + Sync + 'static.
/// Arrange: compile-time trait-bound assertions over substitute and error types.
/// Act: instantiate generic Send + Sync helper assertions.
/// Assert: all types satisfy their required concurrency bounds.
#[test]
fn substitute_and_error_types_satisfy_send_sync_bounds() {
    // Arrange
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_error_bounds<T: Error + Send + Sync + 'static>() {}

    // Act
    assert_send_sync::<ClaimVerifierPortSubstitute>();
    assert_error_bounds::<ClaimVerifierSubstituteConfigError>();
    assert_error_bounds::<ClaimVerifierSubstituteError>();
    assert_error_bounds::<ClaimVerifierPortContractError>();

    // Assert
    assert!(std::mem::size_of::<ClaimVerifierPortSubstitute>() > 0);
} // substitute_and_error_types_satisfy_send_sync_bounds
