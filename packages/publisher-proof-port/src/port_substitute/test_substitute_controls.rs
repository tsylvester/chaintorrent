//! Unit tests for [`InMemoryPublisherProofPortSubstitute`] construction, accessors, control validation, poison handling, and snapshots in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{
    MAX_COVERED_VERSION_COUNT, MAX_PROOF_VALIDITY_WINDOW_SECONDS, MIN_COVERED_VERSION_COUNT,
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PublisherProofIdentifier,
};

use super::interface::{
    InMemoryPublisherProofPortSubstitute, MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
    MIN_SUBSTITUTE_TIMESTAMP_SECONDS, PublisherProofClaimSetOverride,
    PublisherProofClaimSetOverrideParams, PublisherProofPackageKey,
    PublisherProofPrincipalAuthorityKey, PublisherProofSubstituteError,
    PublisherProofSubstituteServiceMode,
};
use super::mock::{
    PublisherProofPackageKeyOverrides, PublisherProofPrincipalAuthorityKeyOverrides,
    PublisherProofSubstituteConstructorParamsOverrides,
    PublisherProofSubstituteInitialStateOverrides, build_in_memory_publisher_proof_port_substitute,
    build_publisher_proof_claim_set_override, build_publisher_proof_claim_set_override_params,
    build_publisher_proof_package_key, build_publisher_proof_principal_authority_key,
    build_publisher_proof_substitute_constructor_params,
    build_publisher_proof_substitute_initial_state,
};
use super::test_harness::{declaration_for, verification_token};

/// Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-TRY-NEW-INVALID-STATE
/// Contract: InMemoryPublisherProofPortSubstitute::try_new refuses every invalid repository URI, package namespace, package name, covered version count, fixed timestamp, and validity window in initial_state.
/// Arrange: eight constructor param sets each violating a single initial-state invariant.
/// Act: invoke InMemoryPublisherProofPortSubstitute::try_new on each invalid configuration.
/// Assert: each call returns the exact expected PublisherProofSubstituteError variant.
#[test]
fn try_new_refuses_every_invalid_initial_state_field() {
    // Arrange
    let make_params = |initial_state| {
        build_publisher_proof_substitute_constructor_params(
            PublisherProofSubstituteConstructorParamsOverrides {
                initial_state: Some(initial_state),
                ..Default::default()
            },
        )
    };
    let bad_uri = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            revoked_repository_uris: Some(BTreeSet::from(["http://insecure.example".to_owned()])),
            ..Default::default()
        },
    ));
    let bad_ns = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            revoked_packages: Some(BTreeSet::from([PublisherProofPackageKey {
                package_namespace: "UPPER".to_owned(),
                package_name: "valid-pkg".to_owned(),
            }])),
            ..Default::default()
        },
    ));
    let bad_name = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            provenance_available_packages: Some(BTreeSet::from([PublisherProofPackageKey {
                package_namespace: "npm".to_owned(),
                package_name: "bad space".to_owned(),
            }])),
            ..Default::default()
        },
    ));
    let bad_authority = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            revoked_principal_authorities: Some(BTreeSet::from([
                PublisherProofPrincipalAuthorityKey {
                    package: PublisherProofPackageKey {
                        package_namespace: String::new(),
                        package_name: "pkg".to_owned(),
                    },
                    claimant_principal: build_principal_id(
                        PrincipalIdConstructorParamsOverrides::default(),
                    ),
                },
            ])),
            ..Default::default()
        },
    ));
    let bad_override_count = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            package_claim_set_overrides: Some(BTreeMap::from([(
                build_publisher_proof_package_key(PublisherProofPackageKeyOverrides::default()),
                PublisherProofClaimSetOverride {
                    claim_set_root: build_ct_merkle_512_root(
                        CtMerkle512RootConstructorParamsOverrides::default(),
                    ),
                    escrow_covered_version_count: 0,
                },
            )])),
            ..Default::default()
        },
    ));
    let bad_ts_zero = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            fixed_verified_at_unix_seconds: Some(Some(0)),
            ..Default::default()
        },
    ));
    let bad_ts_max = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            fixed_verified_at_unix_seconds: Some(Some(
                MAX_SUBSTITUTE_TIMESTAMP_SECONDS.saturating_add(1),
            )),
            ..Default::default()
        },
    ));
    let bad_window = make_params(build_publisher_proof_substitute_initial_state(
        PublisherProofSubstituteInitialStateOverrides {
            verdict_validity_window_seconds: Some(Some(
                MAX_PROOF_VALIDITY_WINDOW_SECONDS.saturating_add(1),
            )),
            ..Default::default()
        },
    ));

    // Act
    let r_uri = InMemoryPublisherProofPortSubstitute::try_new(bad_uri);
    let r_ns = InMemoryPublisherProofPortSubstitute::try_new(bad_ns);
    let r_name = InMemoryPublisherProofPortSubstitute::try_new(bad_name);
    let r_auth = InMemoryPublisherProofPortSubstitute::try_new(bad_authority);
    let r_count = InMemoryPublisherProofPortSubstitute::try_new(bad_override_count);
    let r_ts_zero = InMemoryPublisherProofPortSubstitute::try_new(bad_ts_zero);
    let r_ts_max = InMemoryPublisherProofPortSubstitute::try_new(bad_ts_max);
    let r_window = InMemoryPublisherProofPortSubstitute::try_new(bad_window);

    // Assert
    assert_eq!(
        r_uri.err(),
        Some(PublisherProofSubstituteError::InvalidRepositoryUri { byte_length: 23 })
    );
    assert_eq!(
        r_ns.err(),
        Some(PublisherProofSubstituteError::InvalidPackageNamespace { byte_length: 5 })
    );
    assert_eq!(
        r_name.err(),
        Some(PublisherProofSubstituteError::InvalidPackageName { byte_length: 9 })
    );
    assert_eq!(
        r_auth.err(),
        Some(PublisherProofSubstituteError::InvalidPackageNamespace { byte_length: 0 })
    );
    assert_eq!(
        r_count.err(),
        Some(
            PublisherProofSubstituteError::CoveredVersionCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_COVERED_VERSION_COUNT,
                max_count: MAX_COVERED_VERSION_COUNT,
            }
        )
    );
    assert_eq!(
        r_ts_zero.err(),
        Some(PublisherProofSubstituteError::InvalidFixedTimestamp {
            actual_seconds: 0,
            min_seconds: MIN_SUBSTITUTE_TIMESTAMP_SECONDS,
            max_seconds: MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
        })
    );
    assert_eq!(
        r_ts_max.err(),
        Some(PublisherProofSubstituteError::InvalidFixedTimestamp {
            actual_seconds: MAX_SUBSTITUTE_TIMESTAMP_SECONDS.saturating_add(1),
            min_seconds: MIN_SUBSTITUTE_TIMESTAMP_SECONDS,
            max_seconds: MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
        })
    );
    assert_eq!(
        r_window.err(),
        Some(PublisherProofSubstituteError::ValidityWindowOutOfBounds {
            actual_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS.saturating_add(1),
            min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
            max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
        })
    );
} // try_new_refuses_every_invalid_initial_state_field

/// Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-TRY-NEW-ADMITTED, BRANCH-SUBSTITUTE-DECLARATION-AND-IDENTIFIER
/// Contract: try_new admits valid initial state with empty invocation history and declaration()/identifier() project without locking mutable state.
/// Arrange: valid MaintainerOauth constructor params with boundary timestamp, validity window, and override.
/// Act: construct substitute via try_new, inspect snapshot(), then poison the state lock and call declaration() and identifier().
/// Assert: snapshot matches initial configuration with empty recorded_invocations and total_invocations == 0, and declaration()/identifier() still succeed after lock poisoning.
#[test]
fn try_new_admits_valid_state_and_accessors_do_not_lock() {
    // Arrange
    let decl = declaration_for(PublisherProofIdentifier::MaintainerOauth);
    let pkg = build_publisher_proof_package_key(PublisherProofPackageKeyOverrides::default());
    let claim_override = build_publisher_proof_claim_set_override(Default::default());
    let params = build_publisher_proof_substitute_constructor_params(
        PublisherProofSubstituteConstructorParamsOverrides {
            declaration: Some(decl.clone()),
            initial_state: Some(build_publisher_proof_substitute_initial_state(
                PublisherProofSubstituteInitialStateOverrides {
                    service_mode: Some(PublisherProofSubstituteServiceMode::Healthy),
                    package_claim_set_overrides: Some(BTreeMap::from([(
                        pkg.clone(),
                        claim_override,
                    )])),
                    fixed_verified_at_unix_seconds: Some(Some(MIN_SUBSTITUTE_TIMESTAMP_SECONDS)),
                    verdict_validity_window_seconds: Some(Some(MIN_PROOF_VALIDITY_WINDOW_SECONDS)),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let substitute = match InMemoryPublisherProofPortSubstitute::try_new(params) {
        Ok(sub) => sub,
        Err(err) => {
            assert_eq!(Err(err), Ok(()));
            return;
        }
    };
    let snap = substitute.snapshot();
    substitute.poison_state_lock_for_test();
    let observed_decl = substitute.declaration().clone();
    let observed_id = substitute.identifier();

    // Assert
    let Ok(snapshot) = snap else {
        assert!(snap.is_ok());
        return;
    };
    assert_eq!(
        snapshot.identifier,
        PublisherProofIdentifier::MaintainerOauth
    );
    assert_eq!(
        snapshot.service_mode,
        PublisherProofSubstituteServiceMode::Healthy
    );
    assert_eq!(
        snapshot.package_claim_set_overrides.get(&pkg),
        Some(&claim_override)
    );
    assert_eq!(
        snapshot.fixed_verified_at_unix_seconds,
        Some(MIN_SUBSTITUTE_TIMESTAMP_SECONDS)
    );
    assert_eq!(
        snapshot.verdict_validity_window_seconds,
        Some(MIN_PROOF_VALIDITY_WINDOW_SECONDS)
    );
    assert!(snapshot.recorded_invocations.is_empty());
    assert_eq!(snapshot.total_invocations, 0);
    assert_eq!(observed_decl, decl);
    assert_eq!(observed_id, PublisherProofIdentifier::MaintainerOauth);
} // try_new_admits_valid_state_and_accessors_do_not_lock

/// Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-CONTROL-VALIDATION-REFUSED
/// Contract: control setters validate every input before locking state so invalid inputs return exact errors without mutating substitute state.
/// Arrange: healthy substitute and baseline snapshot.
/// Act: invoke every validating control setter with invalid inputs.
/// Assert: every call returns its exact PublisherProofSubstituteError and the post-call snapshot equals the baseline snapshot.
#[test]
fn control_setters_refuse_invalid_inputs_without_mutating_state() {
    // Arrange
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    let baseline = substitute.snapshot();
    let wrong_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x11_u8; 16]),
    });
    let bad_pkg = PublisherProofPackageKey {
        package_namespace: "BAD_NS".to_owned(),
        package_name: "pkg".to_owned(),
    };
    let bad_auth = build_publisher_proof_principal_authority_key(
        PublisherProofPrincipalAuthorityKeyOverrides {
            package: Some(bad_pkg.clone()),
            ..Default::default()
        },
    );
    let bad_override = PublisherProofClaimSetOverrideParams {
        package: build_publisher_proof_package_key(PublisherProofPackageKeyOverrides::default()),
        claim_set_root: build_ct_merkle_512_root(
            CtMerkle512RootConstructorParamsOverrides::default(),
        ),
        escrow_covered_version_count: MAX_COVERED_VERSION_COUNT.saturating_add(1),
    };

    // Act
    let r_token = substitute.revoke_oauth_token(&wrong_secret);
    let r_uri = substitute.revoke_repository_uri("https://bad space");
    let r_bundle = substitute.revoke_sigstore_bundle_bytes(&[]);
    let r_pkg = substitute.revoke_package(bad_pkg.clone());
    let r_auth = substitute.revoke_principal_authority(bad_auth);
    let r_prov = substitute.mark_package_provenance_available(bad_pkg);
    let r_override = substitute.set_package_claim_set_override(bad_override);
    let r_ts = substitute.set_fixed_verified_at_unix_seconds(Some(0));
    let r_window = substitute.set_verdict_validity_window_seconds(Some(0));
    let after = substitute.snapshot();

    // Assert
    assert_eq!(
        r_token,
        Err(PublisherProofSubstituteError::InvalidOAuthTokenSecretForm {
            actual_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 16,
            },
        })
    );
    assert_eq!(
        r_uri,
        Err(PublisherProofSubstituteError::InvalidRepositoryUri { byte_length: 17 })
    );
    assert_eq!(
        r_bundle,
        Err(PublisherProofSubstituteError::EmptySigstoreBundleBytes)
    );
    assert_eq!(
        r_pkg,
        Err(PublisherProofSubstituteError::InvalidPackageNamespace { byte_length: 6 })
    );
    assert_eq!(
        r_auth,
        Err(PublisherProofSubstituteError::InvalidPackageNamespace { byte_length: 6 })
    );
    assert_eq!(
        r_prov,
        Err(PublisherProofSubstituteError::InvalidPackageNamespace { byte_length: 6 })
    );
    assert_eq!(
        r_override,
        Err(
            PublisherProofSubstituteError::CoveredVersionCountOutOfBounds {
                actual_count: MAX_COVERED_VERSION_COUNT.saturating_add(1),
                min_count: MIN_COVERED_VERSION_COUNT,
                max_count: MAX_COVERED_VERSION_COUNT,
            }
        )
    );
    assert_eq!(
        r_ts,
        Err(PublisherProofSubstituteError::InvalidFixedTimestamp {
            actual_seconds: 0,
            min_seconds: MIN_SUBSTITUTE_TIMESTAMP_SECONDS,
            max_seconds: MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
        })
    );
    assert_eq!(
        r_window,
        Err(PublisherProofSubstituteError::ValidityWindowOutOfBounds {
            actual_seconds: 0,
            min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
            max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
        })
    );
    assert_eq!(after, baseline);
} // control_setters_refuse_invalid_inputs_without_mutating_state

/// Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-CONTROL-LOCK-POISONED
/// Contract: every control setter and snapshot fails closed with StateLockPoisoned when the substitute mutex is poisoned.
/// Arrange: valid substitute whose state mutex has been poisoned.
/// Act: invoke snapshot and all 13 control setters with valid inputs.
/// Assert: every call returns Err(PublisherProofSubstituteError::StateLockPoisoned).
#[test]
fn control_setters_and_snapshot_fail_closed_on_poisoned_lock() {
    // Arrange
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    let token = verification_token(b"valid_token_poison_test_01");
    let token_digest = match InMemoryPublisherProofPortSubstitute::oauth_token_digest(&token) {
        Ok(d) => d,
        Err(err) => {
            assert_eq!(Err(err), Ok(()));
            return;
        }
    };
    let bundle_digest =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let pkg = build_publisher_proof_package_key(PublisherProofPackageKeyOverrides::default());
    let auth = build_publisher_proof_principal_authority_key(
        PublisherProofPrincipalAuthorityKeyOverrides::default(),
    );
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let claim_params = build_publisher_proof_claim_set_override_params(Default::default());
    substitute.poison_state_lock_for_test();

    // Act
    let results = [
        substitute.snapshot().map(|_| ()),
        substitute.set_service_mode(PublisherProofSubstituteServiceMode::UpstreamUnavailable),
        substitute.revoke_oauth_token(&token),
        substitute.revoke_oauth_token_digest(token_digest),
        substitute.revoke_repository_uri("https://github.com/org/repo"),
        substitute.revoke_sigstore_bundle_digest(bundle_digest),
        substitute.revoke_sigstore_bundle_bytes(b"bundle-bytes"),
        substitute.revoke_package(pkg.clone()),
        substitute.revoke_principal_authority(auth),
        substitute.revoke_principal(principal),
        substitute.mark_package_provenance_available(pkg),
        substitute.set_package_claim_set_override(claim_params),
        substitute.set_fixed_verified_at_unix_seconds(Some(1_700_000_000)),
        substitute.set_verdict_validity_window_seconds(Some(600)),
    ];

    // Assert
    for outcome in results {
        assert_eq!(
            outcome,
            Err(PublisherProofSubstituteError::StateLockPoisoned)
        );
    }
} // control_setters_and_snapshot_fail_closed_on_poisoned_lock

/// Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-CONTROL-OR-SNAPSHOT-SUCCESS
/// Contract: every valid control mutation updates the corresponding state field and is reflected faithfully by snapshot().
/// Arrange: healthy empty substitute and distinct valid revocation, availability, override, timestamp, and window inputs.
/// Act: apply all 13 control setters and read snapshot().
/// Assert: every control returns Ok(()) and snapshot() contains every configured revocation, override, mode, timestamp, and window.
#[test]
fn control_setters_update_state_and_snapshot_reflects_every_field() {
    // Arrange
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    let token_a = verification_token(b"valid_token_control_a_001");
    let token_b = verification_token(b"valid_token_control_b_002");
    let digest_a = match InMemoryPublisherProofPortSubstitute::oauth_token_digest(&token_a) {
        Ok(d) => d,
        Err(err) => {
            assert_eq!(Err(err), Ok(()));
            return;
        }
    };
    let digest_b = match InMemoryPublisherProofPortSubstitute::oauth_token_digest(&token_b) {
        Ok(d) => d,
        Err(err) => {
            assert_eq!(Err(err), Ok(()));
            return;
        }
    };
    let bundle_bytes = b"sigstore-bundle-revoked-bytes-01";
    let bundle_digest_from_bytes =
        match InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(bundle_bytes) {
            Ok(d) => d,
            Err(err) => {
                assert_eq!(Err(err), Ok(()));
                return;
            }
        };
    let direct_bundle_digest =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
            bytes: Some([0x88_u8; MERKLE_ROOT_BYTE_LENGTH]),
        });
    let pkg = build_publisher_proof_package_key(PublisherProofPackageKeyOverrides::default());
    let auth = build_publisher_proof_principal_authority_key(
        PublisherProofPrincipalAuthorityKeyOverrides::default(),
    );
    let principal = auth.claimant_principal.clone();
    let override_params = build_publisher_proof_claim_set_override_params(Default::default());

    // Act
    assert_eq!(
        substitute.set_service_mode(PublisherProofSubstituteServiceMode::DeadlineExceeded),
        Ok(())
    );
    assert_eq!(substitute.revoke_oauth_token(&token_a), Ok(()));
    assert_eq!(substitute.revoke_oauth_token_digest(digest_b), Ok(()));
    assert_eq!(
        substitute.revoke_repository_uri("https://github.com/org/revoked"),
        Ok(())
    );
    assert_eq!(
        substitute.revoke_sigstore_bundle_digest(direct_bundle_digest),
        Ok(())
    );
    assert_eq!(
        substitute.revoke_sigstore_bundle_bytes(bundle_bytes),
        Ok(())
    );
    assert_eq!(substitute.revoke_package(pkg.clone()), Ok(()));
    assert_eq!(substitute.revoke_principal_authority(auth.clone()), Ok(()));
    assert_eq!(substitute.revoke_principal(principal.clone()), Ok(()));
    assert_eq!(
        substitute.mark_package_provenance_available(pkg.clone()),
        Ok(())
    );
    assert_eq!(
        substitute.set_package_claim_set_override(override_params.clone()),
        Ok(())
    );
    assert_eq!(
        substitute.set_fixed_verified_at_unix_seconds(Some(1_700_000_500)),
        Ok(())
    );
    assert_eq!(
        substitute.set_verdict_validity_window_seconds(Some(900)),
        Ok(())
    );
    let snap = substitute.snapshot();

    // Assert
    let Ok(snapshot) = snap else {
        assert!(snap.is_ok());
        return;
    };
    assert_eq!(
        snapshot.service_mode,
        PublisherProofSubstituteServiceMode::DeadlineExceeded
    );
    assert!(snapshot.revoked_oauth_token_digests.contains(&digest_a));
    assert!(snapshot.revoked_oauth_token_digests.contains(&digest_b));
    assert!(
        snapshot
            .revoked_repository_uris
            .contains("https://github.com/org/revoked")
    );
    assert!(
        snapshot
            .revoked_sigstore_bundle_digests
            .contains(&direct_bundle_digest)
    );
    assert!(
        snapshot
            .revoked_sigstore_bundle_digests
            .contains(&bundle_digest_from_bytes)
    );
    assert!(snapshot.revoked_packages.contains(&pkg));
    assert!(snapshot.revoked_principal_authorities.contains(&auth));
    assert!(snapshot.revoked_principals.contains(&principal));
    assert!(snapshot.provenance_available_packages.contains(&pkg));
    assert_eq!(
        snapshot
            .package_claim_set_overrides
            .get(&override_params.package),
        Some(&PublisherProofClaimSetOverride {
            claim_set_root: override_params.claim_set_root,
            escrow_covered_version_count: override_params.escrow_covered_version_count,
        })
    );
    assert_eq!(snapshot.fixed_verified_at_unix_seconds, Some(1_700_000_500));
    assert_eq!(snapshot.verdict_validity_window_seconds, Some(900));
} // control_setters_update_state_and_snapshot_reflects_every_field
