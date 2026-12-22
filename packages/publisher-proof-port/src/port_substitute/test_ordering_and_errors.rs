//! Unit tests for closed-set ordering/spellings/codes, digest helpers, error `Display`/`Error::source`, and secret-free `Debug` in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use crate::declaration::{
    MAX_OAUTH_TOKEN_BYTES, MAX_SIGSTORE_BUNDLE_BYTES, MIN_OAUTH_TOKEN_BYTES,
    PublisherProofDeclarationError, PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
};
use crate::error::PublisherProofDisposition;

use super::interface::{
    InMemoryPublisherProofPortSubstitute, MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
    MIN_SUBSTITUTE_TIMESTAMP_SECONDS, PublisherProofOuterEdgeScenario,
    PublisherProofPortContractCheck, PublisherProofPortRefusalScenario,
    PublisherProofSubstituteError, PublisherProofSubstituteMemberError,
    PublisherProofSubstituteOutcomeKind, PublisherProofSubstituteServiceMode,
};
use super::interface_contract::PublisherProofPortContractError;
use super::mock::{
    PublisherProofPortContractDepsOverrides, PublisherProofSubstituteConstructorParamsOverrides,
    build_in_memory_publisher_proof_port_substitute, build_publisher_proof_port_contract_deps,
};
use super::test_harness::{declaration_for, outer_edge_ports_for, verification_token};

fn assert_closed_set_invariants<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
) {
    assert!(!all.is_empty());
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
    let mut seen_names = BTreeSet::new();
    for (idx, &item) in all.iter().enumerate() {
        let code = code_of(item);
        assert!(code > 0_u8);
        assert_eq!(usize::from(code), idx.saturating_add(1));
        let name = name_of(item);
        assert!(!name.is_empty());
        assert!(seen_names.insert(name));
    }
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(code_of(pair[0]) < code_of(pair[1]));
    }
}

/// Covers: PC-01, PC-02, PC-03, BRANCH-CLOSED-SET-ORDER-SPELLING-AND-CODE
/// Contract: every closed enum in port_substitute orders in strictly ascending ALL and nonzero wire_code order with distinct canonical snake-case spellings.
/// Arrange: ALL slices for ServiceMode, OutcomeKind, OuterEdgeScenario, PortRefusalScenario, PortContractCheck, and SubstituteMemberError.
/// Act: compare adjacent Ord/wire_code pairs, round-trip reversed items through BTreeSet, and check exact variant spellings.
/// Assert: every enum matches ALL after BTreeSet sorting, carries strictly ascending 1..=N wire codes, and maps every variant to its canonical spelling.
#[test]
fn closed_enums_preserve_ascending_order_spellings_and_nonzero_wire_codes() {
    // Arrange
    let service_modes = PublisherProofSubstituteServiceMode::ALL;
    let outcome_kinds = PublisherProofSubstituteOutcomeKind::ALL;
    let outer_edges = PublisherProofOuterEdgeScenario::ALL;
    let refusal_scenarios = PublisherProofPortRefusalScenario::ALL;
    let contract_checks = PublisherProofPortContractCheck::ALL;
    let member_errors = PublisherProofSubstituteMemberError::ALL;

    // Act
    assert_closed_set_invariants(
        &service_modes,
        PublisherProofSubstituteServiceMode::name,
        PublisherProofSubstituteServiceMode::wire_code,
    );
    assert_closed_set_invariants(
        &outcome_kinds,
        PublisherProofSubstituteOutcomeKind::name,
        PublisherProofSubstituteOutcomeKind::wire_code,
    );
    assert_closed_set_invariants(
        &outer_edges,
        PublisherProofOuterEdgeScenario::name,
        PublisherProofOuterEdgeScenario::wire_code,
    );
    assert_closed_set_invariants(
        &refusal_scenarios,
        PublisherProofPortRefusalScenario::name,
        PublisherProofPortRefusalScenario::wire_code,
    );
    assert_closed_set_invariants(
        &contract_checks,
        PublisherProofPortContractCheck::name,
        PublisherProofPortContractCheck::wire_code,
    );
    assert_closed_set_invariants(
        &member_errors,
        PublisherProofSubstituteMemberError::name,
        PublisherProofSubstituteMemberError::wire_code,
    );

    // Assert
    assert_eq!(service_modes.len(), 5);
    assert_eq!(outcome_kinds.len(), 3);
    assert_eq!(outer_edges.len(), 3);
    assert_eq!(refusal_scenarios.len(), 4);
    assert_eq!(contract_checks.len(), 8);
    assert_eq!(member_errors.len(), 11);
    assert_eq!(
        PublisherProofSubstituteServiceMode::ResponseSizeLimitExceeded.name(),
        "response_size_limit_exceeded"
    );
    assert_eq!(
        PublisherProofSubstituteOutcomeKind::PreEffectFailed.name(),
        "pre_effect_failed"
    );
    assert_eq!(
        PublisherProofPortRefusalScenario::RevokedOAuthToken.name(),
        "revoked_oauth_token"
    );
    assert_eq!(
        PublisherProofPortContractCheck::StrengthAndAvailabilityEnforcement.name(),
        "strength_and_availability_enforcement"
    );
    assert_eq!(
        PublisherProofSubstituteMemberError::UpstreamProvenancePrecedenceRequired.name(),
        "upstream_provenance_precedence_required"
    );
} // closed_enums_preserve_ascending_order_spellings_and_nonzero_wire_codes

/// Covers: PC-01, PC-02, PC-03, BRANCH-OUTER-EDGE-EXPECTED-DISPOSITION
/// Contract: PublisherProofOuterEdgeScenario::expected_disposition maps UpstreamUnavailable and DeadlineExceeded to PreEffectFailure and AuthoritativeRefusal to ValueRefusal.
/// Arrange: all three PublisherProofOuterEdgeScenario variants.
/// Act: call expected_disposition on each variant.
/// Assert: UpstreamUnavailable and DeadlineExceeded yield PreEffectFailure while AuthoritativeRefusal yields ValueRefusal.
#[test]
fn outer_edge_scenario_maps_exact_expected_dispositions() {
    // Arrange
    let scenarios = PublisherProofOuterEdgeScenario::ALL;

    // Act
    let mapped: Vec<(PublisherProofOuterEdgeScenario, PublisherProofDisposition)> = scenarios
        .iter()
        .copied()
        .map(|s| (s, s.expected_disposition()))
        .collect();

    // Assert
    assert_eq!(
        mapped,
        vec![
            (
                PublisherProofOuterEdgeScenario::UpstreamUnavailable,
                PublisherProofDisposition::PreEffectFailure,
            ),
            (
                PublisherProofOuterEdgeScenario::DeadlineExceeded,
                PublisherProofDisposition::PreEffectFailure,
            ),
            (
                PublisherProofOuterEdgeScenario::AuthoritativeRefusal,
                PublisherProofDisposition::ValueRefusal,
            ),
        ]
    );
} // outer_edge_scenario_maps_exact_expected_dispositions

/// Covers: PC-01, PC-03, BRANCH-OAUTH-TOKEN-DIGEST-INVALID-FORM-OR-LENGTH
/// Contract: oauth_token_digest refuses non-VerificationSecret forms and token lengths exceeding MAX_OAUTH_TOKEN_BYTES.
/// Arrange: a DecryptedCredential secret wrapper and a VerificationSecret wrapper of length MAX_OAUTH_TOKEN_BYTES + 1.
/// Act: invoke InMemoryPublisherProofPortSubstitute::oauth_token_digest on both wrappers.
/// Assert: returns exact InvalidOAuthTokenSecretForm and OAuthTokenLengthOutOfBounds errors.
#[test]
fn oauth_token_digest_refuses_non_verification_form_and_oversized_length() {
    // Arrange
    let wrong_form_descriptor = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let wrong_form = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_form_descriptor),
        secret_bytes: Some(vec![0x55_u8; 16]),
    });
    let oversized_len = MAX_OAUTH_TOKEN_BYTES.saturating_add(1);
    let oversized = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: oversized_len,
        }),
        secret_bytes: Some(vec![0x77_u8; oversized_len]),
    });

    // Act
    let wrong_form_result = InMemoryPublisherProofPortSubstitute::oauth_token_digest(&wrong_form);
    let oversized_result = InMemoryPublisherProofPortSubstitute::oauth_token_digest(&oversized);

    // Assert
    assert_eq!(
        wrong_form_result,
        Err(PublisherProofSubstituteError::InvalidOAuthTokenSecretForm {
            actual_form: wrong_form_descriptor,
        })
    );
    assert_eq!(
        oversized_result,
        Err(PublisherProofSubstituteError::OAuthTokenLengthOutOfBounds {
            actual_bytes: oversized_len,
            min_bytes: MIN_OAUTH_TOKEN_BYTES,
            max_bytes: MAX_OAUTH_TOKEN_BYTES,
        })
    );
} // oauth_token_digest_refuses_non_verification_form_and_oversized_length

/// Covers: PC-01, PC-03, BRANCH-OAUTH-TOKEN-DIGEST-SUCCESS
/// Contract: oauth_token_digest computes a deterministic 64-byte domain-separated KMAC256 KeyedDigest sensitive to token content.
/// Arrange: two identical VerificationSecret OAuth tokens and one distinct token at valid boundary lengths.
/// Act: compute oauth_token_digest on all three tokens.
/// Assert: identical tokens produce identical 64-byte digests while the distinct token produces a different digest.
#[test]
fn oauth_token_digest_produces_deterministic_domain_separated_keyed_digest() {
    // Arrange
    let token_a = verification_token(b"oauth_token_fixture_alpha_001");
    let token_a_copy = verification_token(b"oauth_token_fixture_alpha_001");
    let token_b = verification_token(b"oauth_token_fixture_alpha_002");

    // Act
    let digest_a = InMemoryPublisherProofPortSubstitute::oauth_token_digest(&token_a);
    let digest_a_copy = InMemoryPublisherProofPortSubstitute::oauth_token_digest(&token_a_copy);
    let digest_b = InMemoryPublisherProofPortSubstitute::oauth_token_digest(&token_b);

    // Assert
    let Ok(first) = digest_a else {
        assert!(digest_a.is_ok());
        return;
    };
    assert_eq!(first.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(Ok(first), digest_a_copy);
    assert_ne!(Ok(first), digest_b);
} // oauth_token_digest_produces_deterministic_domain_separated_keyed_digest

/// Covers: PC-01, PC-03, BRANCH-SIGSTORE-BUNDLE-DIGEST-OUT-OF-BOUNDS
/// Contract: sigstore_bundle_digest refuses empty slices and slices exceeding MAX_SIGSTORE_BUNDLE_BYTES.
/// Arrange: an empty byte slice and a byte vector of length MAX_SIGSTORE_BUNDLE_BYTES + 1.
/// Act: invoke InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest on both slices.
/// Assert: returns exact EmptySigstoreBundleBytes and SigstoreBundleLengthExceedsMaximum errors.
#[test]
fn sigstore_bundle_digest_refuses_empty_and_oversized_bundles() {
    // Arrange
    let empty: &[u8] = &[];
    let oversized_len = MAX_SIGSTORE_BUNDLE_BYTES.saturating_add(1);
    let oversized = vec![0x9A_u8; oversized_len];

    // Act
    let empty_result = InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(empty);
    let oversized_result = InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(&oversized);

    // Assert
    assert_eq!(
        empty_result,
        Err(PublisherProofSubstituteError::EmptySigstoreBundleBytes)
    );
    assert_eq!(
        oversized_result,
        Err(
            PublisherProofSubstituteError::SigstoreBundleLengthExceedsMaximum {
                actual_bytes: oversized_len,
                max_bytes: MAX_SIGSTORE_BUNDLE_BYTES,
            }
        )
    );
} // sigstore_bundle_digest_refuses_empty_and_oversized_bundles

/// Covers: PC-01, PC-03, BRANCH-SIGSTORE-BUNDLE-DIGEST-SUCCESS
/// Contract: sigstore_bundle_digest computes deterministic CtMerkle512Root digests across MIN_SIGSTORE_BUNDLE_BYTES..=MAX_SIGSTORE_BUNDLE_BYTES.
/// Arrange: minimum-length (1-byte), typical, and maximum-length (65_536-byte) Sigstore bundle slices.
/// Act: compute sigstore_bundle_digest twice on the typical bundle and once on the min and max bundles.
/// Assert: all succeed, identical inputs match identically, and distinct bundles produce distinct roots.
#[test]
fn sigstore_bundle_digest_computes_deterministic_roots_within_bounds() {
    // Arrange
    let min_bundle = [0x01_u8; 1];
    let typical_bundle = b"sigstore-bundle-payload-fixture-v1";
    let max_bundle = vec![0xCD_u8; MAX_SIGSTORE_BUNDLE_BYTES];

    // Act
    let min_res = InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(&min_bundle);
    let typ_first = InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(typical_bundle);
    let typ_second = InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(typical_bundle);
    let max_res = InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(&max_bundle);

    // Assert
    assert!(min_res.is_ok());
    assert!(typ_first.is_ok());
    assert_eq!(typ_first, typ_second);
    assert!(max_res.is_ok());
    assert_ne!(min_res, typ_first);
    assert_ne!(typ_first, max_res);
} // sigstore_bundle_digest_computes_deterministic_roots_within_bounds

/// Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-ERRORS-DISPLAY-AND-SOURCE
/// Contract: PublisherProofSubstituteMemberError, PublisherProofSubstituteError, and PublisherProofPortContractError render canonical secret-free Display text and return Error::source solely on wrapped upstream variants.
/// Arrange: every variant of all three error enums.
/// Act: format each variant via Display and inspect std::error::Error::source.
/// Assert: every Display output is non-empty and cites canonical spellings, MemberError::source is always None, SubstituteError::source is Some solely for SecretWrapper and MerkleCommitment, and PortContractError::source is Some solely for VerdictDecodeFailed.
#[test]
fn substitute_and_contract_errors_render_canonical_display_and_exact_sources() {
    // Arrange
    let ev_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let vd_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let sub_errors = [
        (
            PublisherProofSubstituteError::InvalidFixedTimestamp {
                actual_seconds: 0,
                min_seconds: MIN_SUBSTITUTE_TIMESTAMP_SECONDS,
                max_seconds: MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
            },
            false,
        ),
        (
            PublisherProofSubstituteError::ValidityWindowOutOfBounds {
                actual_seconds: 0,
                min_seconds: 1,
                max_seconds: 86_400,
            },
            false,
        ),
        (
            PublisherProofSubstituteError::InvalidRepositoryUri { byte_length: 4 },
            false,
        ),
        (
            PublisherProofSubstituteError::InvalidPackageNamespace { byte_length: 0 },
            false,
        ),
        (
            PublisherProofSubstituteError::InvalidPackageName { byte_length: 0 },
            false,
        ),
        (
            PublisherProofSubstituteError::CoveredVersionCountOutOfBounds {
                actual_count: 0,
                min_count: 1,
                max_count: 65_536,
            },
            false,
        ),
        (
            PublisherProofSubstituteError::EmptySigstoreBundleBytes,
            false,
        ),
        (
            PublisherProofSubstituteError::SigstoreBundleLengthExceedsMaximum {
                actual_bytes: 70_000,
                max_bytes: MAX_SIGSTORE_BUNDLE_BYTES,
            },
            false,
        ),
        (
            PublisherProofSubstituteError::InvalidOAuthTokenSecretForm {
                actual_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            },
            false,
        ),
        (
            PublisherProofSubstituteError::OAuthTokenLengthOutOfBounds {
                actual_bytes: 5_000,
                min_bytes: MIN_OAUTH_TOKEN_BYTES,
                max_bytes: MAX_OAUTH_TOKEN_BYTES,
            },
            false,
        ),
        (
            PublisherProofSubstituteError::SecretWrapper(
                SecretWrapperError::ZeroDeclaredByteLength,
            ),
            true,
        ),
        (
            PublisherProofSubstituteError::MerkleCommitment(
                MerkleCommitmentError::EmptyCanonicalEncoding,
            ),
            true,
        ),
        (PublisherProofSubstituteError::StateLockPoisoned, false),
    ];
    let contract_errors = [
        (
            PublisherProofPortContractError::MemberNotRegistered {
                identifier: PublisherProofIdentifier::Provenance,
            },
            false,
        ),
        (PublisherProofPortContractError::EmptyValidCases, false),
        (PublisherProofPortContractError::EmptyRefusalCases, false),
        (
            PublisherProofPortContractError::MissingOuterEdgeScenarioPort {
                scenario: PublisherProofOuterEdgeScenario::DeadlineExceeded,
            },
            false,
        ),
        (
            PublisherProofPortContractError::ValidCaseRejected {
                check: PublisherProofPortContractCheck::ValidVerification,
                evidence_form: ev_form,
                disposition: PublisherProofDisposition::PreEffectFailure,
            },
            false,
        ),
        (
            PublisherProofPortContractError::VerdictDecodeFailed {
                check: PublisherProofPortContractCheck::ValidVerification,
                expected_form: vd_form,
                error: PublisherProofDeclarationError::EmptyProductEncoding,
            },
            true,
        ),
        (
            PublisherProofPortContractError::VerdictInvariantViolation {
                check: PublisherProofPortContractCheck::ValidVerification,
                expected_form: vd_form,
            },
            false,
        ),
        (
            PublisherProofPortContractError::NonDeterministicRepeatVerdict {
                evidence_form: ev_form,
            },
            false,
        ),
        (
            PublisherProofPortContractError::SecretMaterialLeakedInDiagnostics {
                check: PublisherProofPortContractCheck::ValidVerification,
            },
            false,
        ),
        (
            PublisherProofPortContractError::InvalidCaseAdmitted {
                check: PublisherProofPortContractCheck::RevokedAndInvalidRefusal,
                evidence_form: ev_form,
            },
            false,
        ),
        (
            PublisherProofPortContractError::UnexpectedFailureDisposition {
                check: PublisherProofPortContractCheck::OuterEdgeScenarioHandling,
                expected_disposition: PublisherProofDisposition::PreEffectFailure,
                actual_disposition: PublisherProofDisposition::ValueRefusal,
            },
            false,
        ),
        (
            PublisherProofPortContractError::MissingOpaqueMemberSource {
                scenario: PublisherProofOuterEdgeScenario::UpstreamUnavailable,
            },
            false,
        ),
        (
            PublisherProofPortContractError::UnexpectedRefusalDetail {
                check: PublisherProofPortContractCheck::UnselectedIdentifierRefusal,
            },
            false,
        ),
    ];

    // Act
    let member_results: Vec<(String, &'static str, bool)> =
        PublisherProofSubstituteMemberError::ALL
            .iter()
            .map(|err| (err.to_string(), err.name(), err.source().is_some()))
            .collect();
    let sub_results: Vec<(String, bool, bool)> = sub_errors
        .iter()
        .map(|(err, expected)| (err.to_string(), err.source().is_some(), *expected))
        .collect();
    let contract_results: Vec<(String, bool, bool)> = contract_errors
        .iter()
        .map(|(err, expected)| (err.to_string(), err.source().is_some(), *expected))
        .collect();

    // Assert
    for (rendered, name, has_source) in member_results {
        assert!(rendered.contains(name));
        assert!(!has_source);
    }
    for (rendered, has_source, expect_source) in sub_results {
        assert!(!rendered.is_empty());
        assert_eq!(has_source, expect_source);
    }
    for (rendered, has_source, expect_source) in contract_results {
        assert!(!rendered.is_empty());
        assert_eq!(has_source, expect_source);
    }
} // substitute_and_contract_errors_render_canonical_display_and_exact_sources

/// Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-DEBUG-SECRET-FREE
/// Contract: Debug on InMemoryPublisherProofPortSubstitute and PublisherProofPortContractDeps formats metadata, counts, and placeholders without panicking on poisoned locks or leaking raw OAuth tokens.
/// Arrange: healthy substitute with a revoked sentinel OAuth token, a poisoned substitute, and PublisherProofPortContractDeps with outer-edge ports.
/// Act: format all three via std::fmt::Debug.
/// Assert: healthy substitute omits the raw token and cites Healthy, poisoned substitute renders "<poisoned>" without panicking, and contract deps renders "<dyn IPublisherProofPort>".
#[test]
fn debug_formatting_is_secret_free_and_poison_safe() {
    // Arrange
    let sentinel = b"SECRET_OAUTH_TOKEN_DEBUG_CHECK_99";
    let token = verification_token(sentinel);
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    assert!(substitute.revoke_oauth_token(&token).is_ok());

    let poisoned = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    poisoned.poison_state_lock_for_test();

    let decl = declaration_for(PublisherProofIdentifier::Provenance);
    let contract_deps =
        build_publisher_proof_port_contract_deps(PublisherProofPortContractDepsOverrides {
            outer_edge_refusal_ports: Some(outer_edge_ports_for(&decl)),
            ..Default::default()
        });

    // Act
    let healthy_debug = format!("{substitute:?}");
    let poisoned_debug = format!("{poisoned:?}");
    let deps_debug = format!("{contract_deps:?}");

    // Assert
    assert!(healthy_debug.contains("InMemoryPublisherProofPortSubstitute"));
    assert!(healthy_debug.contains("Healthy"));
    assert!(!healthy_debug.contains("SECRET_OAUTH_TOKEN_DEBUG_CHECK_99"));
    assert!(poisoned_debug.contains("<poisoned>"));
    assert!(deps_debug.contains("PublisherProofPortContractDeps"));
    assert!(deps_debug.contains("<dyn IPublisherProofPort>"));
} // debug_formatting_is_secret_free_and_poison_safe
