//! Unit tests covering [`IngestDeclarationError`] `Display`/`Error::source`, `proptest` form generators, and [`run_ingest_declaration_form_conformance`] for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use package_host_port::declaration::{
    PackageHostDeclarationError, PackageNamespaceIdentifier,
    ValidatedPackageAliasKeyParamsOverrides, build_package_alias_key,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};
use protocol_products::key_commitment::{
    KeyCommitmentError, SignatureSchemeId, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MerkleCommitmentError,
    build_ct_merkle_512_root,
};

use super::interface::{
    IngestAttestationSchemePolicy, IngestDeclarationError, IngestDomain, IngestEncodingVersion,
    IngestIdentifier, IngestInputSlot, MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
    UpstreamTarballProduct,
};
use super::mock::{
    DecodeEscrowProvenanceParamsOverrides, DecodeReleaseAttestationParamsOverrides,
    DecodeUpstreamTarballParamsOverrides, IngestFormConformanceCheck, IngestFormConformanceDeps,
    IngestFormConformanceError, IngestFormConformanceParamsOverrides,
    IngestFormConformancePayloadOverrides, IngestFormProductSample, IngestFormRegressionCase,
    arb_malformed_escrow_provenance_product, arb_malformed_release_attestation_product,
    arb_malformed_upstream_tarball_product, build_decode_escrow_provenance_params,
    build_decode_release_attestation_params, build_decode_upstream_tarball_params,
    build_escrow_provenance_form_samples, build_ingest_form_conformance_params,
    build_ingest_form_conformance_payload, build_release_attestation_form_samples,
    build_upstream_tarball_form_samples, run_ingest_declaration_form_conformance,
};

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: IngestDeclarationError renders non-empty secret-free Display text for every variant, delegates Error::source for all six dependency wrappers, and returns None for local errors.
/// Arrange: all six dependency-wrapping error variants and representative local variants covering every category.
/// Act: format Display and inspect Error::source() on each error.
/// Assert: all Display strings are non-empty, all six dependency wrappers downcast to their exact inner type via Error::source(), and local errors return None.
#[test]
fn ingest_declaration_error_display_and_source_behave_faithfully() {
    // Arrange
    let alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let forbidden_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };

    let dep_pkg = IngestDeclarationError::PackageHostDeclaration(
        PackageHostDeclarationError::EmptyRawRequest,
    );
    let dep_secret = IngestDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let dep_idem = IngestDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyChildIdentityLabel,
    );
    let dep_deploy =
        IngestDeclarationError::DeploymentIdentity(DeploymentIdentityError::EmptyProductEncoding);
    let dep_merkle =
        IngestDeclarationError::MerkleCommitment(MerkleCommitmentError::EmptyCanonicalEncoding);
    let dep_key = IngestDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding);

    let locals = vec![
        IngestDeclarationError::EmptyProductEncoding,
        IngestDeclarationError::UnsupportedEncodingVersion { wire_code: 9 },
        IngestDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: 99,
            max_bytes: 64,
        },
        IngestDeclarationError::MalformedCanonicalFrame,
        IngestDeclarationError::NonCanonicalReencoding,
        IngestDeclarationError::UnknownIdentifierName {
            domain: IngestDomain::Domain,
            unrecognized_name: "bogus".to_owned(),
        },
        IngestDeclarationError::UnknownWireCode {
            domain: IngestDomain::EncodingVersion,
            wire_code: 0,
        },
        IngestDeclarationError::FingerprintContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
        },
        IngestDeclarationError::FingerprintTranscriptOverflow,
        IngestDeclarationError::TarballCeilingOutOfBounds {
            attempted_bytes: 1,
            min_bytes: 1_024,
            max_bytes: 524_288,
        },
        IngestDeclarationError::EmptyTarballPayload,
        IngestDeclarationError::TarballExceedsCeiling {
            actual_bytes: 2_048,
            ceiling_bytes: 1_024,
        },
        IngestDeclarationError::TarballContentLengthMismatch {
            declared_content_length: 100,
            actual_bytes: 50,
        },
        IngestDeclarationError::DeadlineOutOfBounds {
            attempted_millis: 1,
            min_millis: 100,
            max_millis: 120_000,
        },
        IngestDeclarationError::RetryAttemptsOutOfBounds {
            attempted_count: 9,
            max_count: 5,
        },
        IngestDeclarationError::RetryBackoffOutOfBounds {
            attempted_millis: 1,
            min_millis: 25,
            max_millis: 30_000,
            deadline_millis: 1_000,
        },
        IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias,
        IngestDeclarationError::TarballIntegrityMismatch,
        IngestDeclarationError::InvalidUpstreamTlsProfileForm {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        },
        IngestDeclarationError::DisallowedAttestationScheme {
            policy: IngestAttestationSchemePolicy::EcdsaP256Only,
            scheme_id: SignatureSchemeId::MlDsa87,
        },
        IngestDeclarationError::AllZeroSourceKeyId,
        IngestDeclarationError::AllZeroSourcePublicKey,
        IngestDeclarationError::ZeroSourceKeyActivationTimestamp,
        IngestDeclarationError::RevocationPrecedesActivation {
            active_from_unix_millis: 20,
            revoked_at_unix_millis: 10,
        },
        IngestDeclarationError::TooManyPublishedSourceKeys {
            actual_count: 33,
            max_count: 32,
        },
        IngestDeclarationError::SourceKeyMapIdMismatch,
        IngestDeclarationError::SourceKeySourceMismatch {
            expected_source: IngestIdentifier::Npm,
            actual_source: IngestIdentifier::Npm,
        },
        IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length: 4 },
        IngestDeclarationError::InvalidAttestationSignatureLength {
            actual_bytes: 12,
            min_bytes: 64,
            max_bytes: 128,
        },
        IngestDeclarationError::AttestationAliasMismatch {
            expected_alias: alias.clone(),
            covered_alias: alias,
        },
        IngestDeclarationError::AttestationIntegrityMismatch,
        IngestDeclarationError::ZeroObservationTimestamp,
        IngestDeclarationError::UnknownPublishedSourceKey {
            source_key_id: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
        },
        IngestDeclarationError::SourceKeySchemeMismatch {
            expected_scheme: SignatureSchemeId::EcdsaP256,
            actual_scheme: SignatureSchemeId::EcdsaP384,
        },
        IngestDeclarationError::InactiveOrRevokedSourceKey {
            observed_at_unix_millis: 50,
            active_from_unix_millis: 100,
            revoked_at_unix_millis: None,
        },
        IngestDeclarationError::ForgedOrInvalidAttestationSignature,
        IngestDeclarationError::RecordedAbsenceCarriesKeyCommitment,
        IngestDeclarationError::VerifiedSignatureMissingKeyCommitment,
        IngestDeclarationError::VerifyingKeyCommitmentMismatch,
        IngestDeclarationError::TooManySupersededDeadRoots {
            actual_count: 65,
            max_count: 64,
        },
        IngestDeclarationError::LiveAssetRootListedAsDead { asset_root: root },
        IngestDeclarationError::FormDescriptorMismatch,
        IngestDeclarationError::ViewDoesNotMatchForm,
        IngestDeclarationError::SourceNamespaceMismatch {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
        },
        IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        IngestDeclarationError::InvertedDeclarationTarballCeilingRange {
            min_bytes: 2_048,
            max_bytes: 1_024,
        },
        IngestDeclarationError::InvertedDeclarationDeadlineRange {
            min_millis: 2_000,
            max_millis: 1_000,
        },
        IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot {
            slot: IngestInputSlot::TarballFetchRequest,
            forbidden_form,
        },
        IngestDeclarationError::IncompleteMemberDeclaration,
    ];

    // Act
    let pkg_source = dep_pkg
        .source()
        .and_then(|s| s.downcast_ref::<PackageHostDeclarationError>());
    let secret_source = dep_secret
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let idem_source = dep_idem
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let deploy_source = dep_deploy
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let merkle_source = dep_merkle
        .source()
        .and_then(|s| s.downcast_ref::<MerkleCommitmentError>());
    let key_source = dep_key
        .source()
        .and_then(|s| s.downcast_ref::<KeyCommitmentError>());

    // Assert
    assert_eq!(
        pkg_source,
        Some(&PackageHostDeclarationError::EmptyRawRequest)
    );
    assert_eq!(secret_source, Some(&SecretWrapperError::EmptyDigestKey));
    assert_eq!(
        idem_source,
        Some(&IdempotencyPrimitiveError::EmptyChildIdentityLabel)
    );
    assert_eq!(
        deploy_source,
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        merkle_source,
        Some(&MerkleCommitmentError::EmptyCanonicalEncoding)
    );
    assert_eq!(key_source, Some(&KeyCommitmentError::EmptyProductEncoding));
    for dep in [
        &dep_pkg,
        &dep_secret,
        &dep_idem,
        &dep_deploy,
        &dep_merkle,
        &dep_key,
    ] {
        assert!(!dep.to_string().is_empty());
    }
    for local in &locals {
        assert!(local.source().is_none());
        assert!(!local.to_string().is_empty());
    }
} // ingest_declaration_error_display_and_source_behave_faithfully

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS, BRANCH-FORM-CONFORMANCE-VIOLATION, BRANCH-FORM-CONFORMANCE-SUCCESS
/// Contract: seeded form builders emit valid decodable products across all variants, malformed generators emit products rejected by decode_receipt, and run_ingest_declaration_form_conformance succeeds on valid runs and reports typed errors on violated regression fixtures.
/// Arrange: deterministic seed, valid sample batches, malformed strategies, valid conformance payload, and corrupted regression fixtures.
/// Act: collect seeded form samples, draw malformed samples, and invoke run_ingest_declaration_form_conformance on valid and violated payloads.
/// Assert: all valid samples decode, all malformed samples fail decode, valid conformance run returns Ok with positive cases_verified, and violated payloads return exact IngestFormConformanceError arms.
#[test]
fn proptest_generators_and_form_conformance_runner_verify_valid_and_refuse_malformed() {
    // Arrange
    let seed = [0x5B_u8; 32];
    let tarball_samples = build_upstream_tarball_form_samples(seed, 2);
    let attestation_samples = build_release_attestation_form_samples(seed, 2);
    let escrow_samples = build_escrow_provenance_form_samples(seed, 2);
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let broken_valid_fixture = IngestFormRegressionCase {
        check: IngestFormConformanceCheck::RegressionFixtureReplay,
        sample: IngestFormProductSample::UpstreamTarball(UpstreamTarballProduct {
            form_descriptor: tarball_samples[0].form_descriptor(),
            canonical_bytes: vec![IngestEncodingVersion::V1.wire_code(), 0xFF_u8],
        }),
    };
    let unexpectedly_valid_malformed = IngestFormRegressionCase {
        check: IngestFormConformanceCheck::MalformedEncodingRefusal,
        sample: IngestFormProductSample::UpstreamTarball(tarball_samples[0].clone()),
    };

    // Act
    let bad_tarball = arb_malformed_upstream_tarball_product(tarball_samples[0].form_descriptor())
        .new_tree(&mut runner)
        .expect("malformed tarball strategy yields tree")
        .current();
    let bad_att =
        arb_malformed_release_attestation_product(attestation_samples[0].form_descriptor())
            .new_tree(&mut runner)
            .expect("malformed attestation strategy yields tree")
            .current();
    let bad_escrow = arb_malformed_escrow_provenance_product(escrow_samples[0].form_descriptor())
        .new_tree(&mut runner)
        .expect("malformed escrow strategy yields tree")
        .current();
    let ok_run = run_ingest_declaration_form_conformance(
        &IngestFormConformanceDeps,
        build_ingest_form_conformance_params(IngestFormConformanceParamsOverrides {
            proptest_cases: Some(4),
            seed: Some(seed),
        }),
        build_ingest_form_conformance_payload(IngestFormConformancePayloadOverrides::default()),
    )
    .expect("conformance runner succeeds over persisted and seeded cases");
    let err_valid = run_ingest_declaration_form_conformance(
        &IngestFormConformanceDeps,
        build_ingest_form_conformance_params(IngestFormConformanceParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(seed),
        }),
        build_ingest_form_conformance_payload(IngestFormConformancePayloadOverrides {
            regression_cases: Some(vec![broken_valid_fixture.clone()]),
        }),
    );
    let err_malformed = run_ingest_declaration_form_conformance(
        &IngestFormConformanceDeps,
        build_ingest_form_conformance_params(IngestFormConformanceParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(seed),
        }),
        build_ingest_form_conformance_payload(IngestFormConformancePayloadOverrides {
            regression_cases: Some(vec![unexpectedly_valid_malformed.clone()]),
        }),
    );

    // Assert
    assert!(!tarball_samples.is_empty());
    for product in &tarball_samples {
        assert!(
            product
                .decode_receipt(build_decode_upstream_tarball_params(
                    DecodeUpstreamTarballParamsOverrides {
                        accepted_form: Some(product.form_descriptor()),
                    },
                ))
                .is_ok()
        );
    }
    assert!(!attestation_samples.is_empty());
    for product in &attestation_samples {
        assert!(
            product
                .decode_receipt(build_decode_release_attestation_params(
                    DecodeReleaseAttestationParamsOverrides {
                        accepted_form: Some(product.form_descriptor()),
                    },
                ))
                .is_ok()
        );
    }
    assert!(!escrow_samples.is_empty());
    for product in &escrow_samples {
        assert!(
            product
                .decode_receipt(build_decode_escrow_provenance_params(
                    DecodeEscrowProvenanceParamsOverrides {
                        accepted_form: Some(product.form_descriptor()),
                    },
                ))
                .is_ok()
        );
    }
    assert!(
        bad_tarball
            .decode_receipt(build_decode_upstream_tarball_params(
                DecodeUpstreamTarballParamsOverrides {
                    accepted_form: Some(bad_tarball.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(
        bad_att
            .decode_receipt(build_decode_release_attestation_params(
                DecodeReleaseAttestationParamsOverrides {
                    accepted_form: Some(bad_att.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(
        bad_escrow
            .decode_receipt(build_decode_escrow_provenance_params(
                DecodeEscrowProvenanceParamsOverrides {
                    accepted_form: Some(bad_escrow.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(ok_run.cases_verified >= 6);
    assert_eq!(
        err_valid,
        Err(IngestFormConformanceError::ValidSampleDecodeFailed {
            check: IngestFormConformanceCheck::RegressionFixtureReplay,
            minimized_regression: Box::new(broken_valid_fixture),
            error: IngestDeclarationError::MalformedCanonicalFrame,
        })
    );
    if let Err(conformance_err) = &err_valid {
        assert_eq!(
            conformance_err
                .source()
                .and_then(|s| s.downcast_ref::<IngestDeclarationError>()),
            Some(&IngestDeclarationError::MalformedCanonicalFrame)
        );
    }
    assert_eq!(
        err_malformed,
        Err(IngestFormConformanceError::MalformedSampleAccepted {
            check: IngestFormConformanceCheck::MalformedEncodingRefusal,
            minimized_regression: Box::new(unexpectedly_valid_malformed),
        })
    );
} // proptest_generators_and_form_conformance_runner_verify_valid_and_refuse_malformed
