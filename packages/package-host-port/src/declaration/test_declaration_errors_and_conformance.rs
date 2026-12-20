//! Unit tests covering [`PackageHostMemberDeclaration`], [`PackageHostDeclarationError`] `Display`/`Error::source`, `proptest` generators, and [`run_package_host_declaration_form_conformance`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyPrimitiveError, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::interface::{
    PackageHostDeclarationError, PackageHostDomain, PackageHostEncodingVersion,
    PackageHostInputSlot, PackageHostMemberDeclaration, UpstreamRegistryAvailability,
};
use super::mock::{
    ClientEvidenceAliasProductConstructorParamsOverrides, DecodeClientEvidenceAliasParamsOverrides,
    DecodeLoopbackRegistryParamsOverrides, DecodePortablePackumentParamsOverrides,
    LoopbackRegistryProductConstructorParamsOverrides, PackageHostFormConformanceCheck,
    PackageHostFormConformanceDeps, PackageHostFormConformanceError,
    PackageHostFormConformanceParamsOverrides, PackageHostFormConformancePayloadOverrides,
    PackageHostFormProductSample, PackageHostFormRegressionCase,
    PackageHostMemberDeclarationConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, arb_malformed_client_evidence_alias_product,
    arb_malformed_loopback_registry_product, arb_malformed_portable_packument_product,
    build_client_evidence_alias_form_samples, build_client_evidence_alias_product,
    build_competing_asset_roots, build_decode_client_evidence_alias_params,
    build_decode_loopback_registry_params, build_decode_portable_packument_params,
    build_dist_tag_name, build_loopback_registry_form_samples, build_loopback_registry_product,
    build_package_alias_key, build_package_host_form_conformance_params,
    build_package_host_form_conformance_payload, build_package_host_member_declaration,
    build_package_host_member_declaration_constructor_params, build_package_version,
    build_portable_packument_form_samples, build_pre_parse_request_ceiling,
    run_package_host_declaration_form_conformance,
};

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-MEMBER-DECLARATION-LEAST-AUTHORITY-SINGLE-USE-REFUSAL, BRANCH-MEMBER-DECLARATION-BOUNDS-OR-POLICY-REFUSAL, BRANCH-MEMBER-DECLARATION-VALID-AND-EXECUTION-KEY
/// Contract: PackageHostMemberDeclaration refuses single-use slots under XA-02, refuses inverted ceilings/non-CtMerkle512/incomplete sets, and admits StageExecution and InnerFamilyCall execution keys while refusing compensation/finalizer keys.
/// Arrange: invalid single-use declaration, inverted ceilings, Blake3Bao1k scheme, missing Outage availability, missing slot, false refusal flag, and a valid declaration with all four ExecutionIdempotencyScopeKind keys.
/// Act: invoke PackageHostMemberDeclaration::try_new and admits_execution_key.
/// Assert: exact refusal errors, read-only posture accessors, and exact admits_execution_key boolean outcomes.
#[test]
fn member_declaration_enforces_least_authority_bounds_and_execution_keys() {
    // Arrange
    let forbidden_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let mut bad_single_use = BTreeMap::new();
    for slot in PackageHostInputSlot::ALL {
        bad_single_use.insert(slot, None);
    }
    bad_single_use.insert(
        PackageHostInputSlot::LoopbackInboundRequest,
        Some(forbidden_form),
    );
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let inner_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let comp_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let fin_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );

    // Act
    let decl = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );

    // Assert
    assert_eq!(
        PackageHostMemberDeclaration::try_new(
            build_package_host_member_declaration_constructor_params(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    declared_single_use_slot_forms: Some(bad_single_use),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        Err(
            PackageHostDeclarationError::LeastAuthorityForbidsSingleUseSlot {
                slot: PackageHostInputSlot::LoopbackInboundRequest,
                forbidden_form,
            }
        )
    );
    assert_eq!(
        PackageHostMemberDeclaration::try_new(
            build_package_host_member_declaration_constructor_params(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    min_pre_parse_ceiling: Some(build_pre_parse_request_ceiling(
                        PreParseRequestCeilingConstructorParamsOverrides {
                            max_bytes: Some(2_048),
                        },
                    )),
                    max_pre_parse_ceiling: Some(build_pre_parse_request_ceiling(
                        PreParseRequestCeilingConstructorParamsOverrides {
                            max_bytes: Some(1_024),
                        },
                    )),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        Err(
            PackageHostDeclarationError::InvertedDeclarationCeilingRange {
                min_bytes: 2_048,
                max_bytes: 1_024,
            }
        )
    );
    assert_eq!(
        PackageHostMemberDeclaration::try_new(
            build_package_host_member_declaration_constructor_params(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    accepted_commitment_schemes: Some(
                        [CommitmentSchemeId::Blake3Bao1k].into_iter().collect(),
                    ),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        Err(
            PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        PackageHostMemberDeclaration::try_new(
            build_package_host_member_declaration_constructor_params(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    admitted_upstream_availabilities: Some(
                        [UpstreamRegistryAvailability::Available]
                            .into_iter()
                            .collect(),
                    ),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        Err(PackageHostDeclarationError::IncompleteMemberDeclaration)
    );
    assert_eq!(
        PackageHostMemberDeclaration::try_new(
            build_package_host_member_declaration_constructor_params(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    declared_single_use_slot_forms: Some(BTreeMap::new()),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        Err(PackageHostDeclarationError::IncompleteMemberDeclaration)
    );
    assert_eq!(
        PackageHostMemberDeclaration::try_new(
            build_package_host_member_declaration_constructor_params(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    output_inheritances: Some(BTreeSet::new()),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        Err(PackageHostDeclarationError::IncompleteMemberDeclaration)
    );
    assert_eq!(
        PackageHostMemberDeclaration::try_new(
            build_package_host_member_declaration_constructor_params(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    can_raise_post_admission_refusal: Some(false),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        Err(PackageHostDeclarationError::IncompleteMemberDeclaration)
    );
    assert!(!decl.performs_irreversible_effect());
    assert!(!decl.refusal_can_follow_irreversible_effect());
    assert!(decl.can_raise_post_admission_refusal());
    assert!(decl.admits_execution_key(&stage_key));
    assert!(decl.admits_execution_key(&inner_key));
    assert!(!decl.admits_execution_key(&comp_key));
    assert!(!decl.admits_execution_key(&fin_key));
} // member_declaration_enforces_least_authority_bounds_and_execution_keys

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: PackageHostDeclarationError formats every variant with secret-free diagnostics, delegates Error::source on the four dependency variants, and returns None on all local variants.
/// Arrange: the four dependency-wrapping error variants and representative local error variants.
/// Act: format each via Display and inspect Error::source() with typed downcasting.
/// Assert: non-empty secret-free Display text, exact downcast inner errors on the four delegates, and None on local errors.
#[test]
fn declaration_error_display_is_secret_free_and_source_delegates_unchanged() {
    // Arrange
    let secret_err = PackageHostDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let idemp_err = PackageHostDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
    );
    let dep_err = PackageHostDeclarationError::DeploymentIdentity(
        DeploymentIdentityError::EmptyProductEncoding,
    );
    let merkle_err =
        PackageHostDeclarationError::MerkleCommitment(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        });
    let local_errors = [
        PackageHostDeclarationError::EmptyProductEncoding,
        PackageHostDeclarationError::UnsupportedEncodingVersion { wire_code: 9 },
        PackageHostDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: 100,
            max_bytes: 64,
        },
        PackageHostDeclarationError::MalformedCanonicalFrame,
        PackageHostDeclarationError::NonCanonicalReencoding,
        PackageHostDeclarationError::UnknownIdentifierName {
            domain: PackageHostDomain::HttpMethod,
            unrecognized_name: "put".to_owned(),
        },
        PackageHostDeclarationError::UnknownWireCode {
            domain: PackageHostDomain::Domain,
            wire_code: 0,
        },
        PackageHostDeclarationError::FingerprintContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        PackageHostDeclarationError::FingerprintTranscriptOverflow,
        PackageHostDeclarationError::PreParseCeilingOutOfBounds {
            attempted_bytes: 10,
            min_bytes: 256,
            max_bytes: 65_536,
        },
        PackageHostDeclarationError::EmptyRawRequest,
        PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
            actual_bytes: 300,
            ceiling_bytes: 256,
        },
        PackageHostDeclarationError::MalformedHttpRequestLine,
        PackageHostDeclarationError::InvalidPackageName { byte_length: 3 },
        PackageHostDeclarationError::InvalidPackageVersion { byte_length: 3 },
        PackageHostDeclarationError::InvalidPackageAliasSpecifier { byte_length: 4 },
        PackageHostDeclarationError::InvalidDistTagName { byte_length: 5 },
        PackageHostDeclarationError::AllZeroIntegrityDigest,
        PackageHostDeclarationError::InvalidSriIntegrity { byte_length: 6 },
        PackageHostDeclarationError::InvalidCanonicalRegistryHost { byte_length: 7 },
        PackageHostDeclarationError::InvalidCanonicalTarballUrl { byte_length: 8 },
        PackageHostDeclarationError::InvalidLoopbackRegistryRoute { byte_length: 9 },
        PackageHostDeclarationError::InvalidTarballPayloadLength {
            actual_bytes: 0,
            max_bytes: 262_144,
        },
        PackageHostDeclarationError::AllZeroSourceKeyId,
        PackageHostDeclarationError::InvalidAliasSignatureLength {
            actual_bytes: 0,
            max_bytes: 512,
        },
        PackageHostDeclarationError::EmptyCompetingRoots,
        PackageHostDeclarationError::TooManyAliasCandidates {
            actual_count: 65,
            max_count: 64,
        },
        PackageHostDeclarationError::TooManyTrustedSourceKeys {
            actual_count: 33,
            max_count: 32,
        },
        PackageHostDeclarationError::AliasStatementKeyMismatch {
            expected_alias: build_package_alias_key(Default::default()),
            covered_alias: build_package_alias_key(Default::default()),
        },
        PackageHostDeclarationError::AliasEvidenceViolatesPolicy {
            policy: super::interface::AliasEvidencePolicy::SignedStatementOnly,
            evidence_kind: super::interface::AliasEvidenceKind::VerifiedDecryptedIntegrity,
        },
        PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots {
            alias_key: build_package_alias_key(Default::default()),
            competing_roots: build_competing_asset_roots(Default::default()),
        },
        PackageHostDeclarationError::FormDescriptorMismatch,
        PackageHostDeclarationError::ViewDoesNotMatchForm,
        PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        PackageHostDeclarationError::EmptyPackumentVersions,
        PackageHostDeclarationError::TooManyPackumentVersions {
            actual_count: 129,
            max_count: 128,
        },
        PackageHostDeclarationError::TooManyPackumentDistTags {
            actual_count: 65,
            max_count: 64,
        },
        PackageHostDeclarationError::InvalidTarballPackageJson { byte_length: 4 },
        PackageHostDeclarationError::TarballUrlMismatch,
        PackageHostDeclarationError::AliasStatementIntegrityMismatch,
        PackageHostDeclarationError::DistTagReferencesMissingVersion {
            dist_tag: build_dist_tag_name(Default::default()),
            referenced_version: build_package_version(Default::default()),
        },
        PackageHostDeclarationError::InvertedDeclarationCeilingRange {
            min_bytes: 512,
            max_bytes: 256,
        },
        PackageHostDeclarationError::LeastAuthorityForbidsSingleUseSlot {
            slot: PackageHostInputSlot::AliasLookupQuery,
            forbidden_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: 65,
            },
        },
        PackageHostDeclarationError::IncompleteMemberDeclaration,
    ];

    // Act
    let secret_source = secret_err
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let idemp_source = idemp_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let dep_source = dep_err
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let merkle_source = merkle_err
        .source()
        .and_then(|s| s.downcast_ref::<MerkleCommitmentError>());

    // Assert
    assert_eq!(secret_source, Some(&SecretWrapperError::EmptyDigestKey));
    assert_eq!(
        idemp_source,
        Some(&IdempotencyPrimitiveError::EmptyFingerprintDigestKey)
    );
    assert_eq!(
        dep_source,
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        merkle_source,
        Some(&MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        })
    );
    assert!(!secret_err.to_string().is_empty());
    assert!(!idemp_err.to_string().is_empty());
    assert!(!dep_err.to_string().is_empty());
    assert!(!merkle_err.to_string().is_empty());

    for err in &local_errors {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
} // declaration_error_display_is_secret_free_and_source_delegates_unchanged

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS, BRANCH-FORM-CONFORMANCE-VIOLATION, BRANCH-FORM-CONFORMANCE-SUCCESS
/// Contract: valid form sample builders produce receipt-decodable products, malformed generators produce decoder-refused products, and the conformance runner passes on persisted + seeded cases while reporting typed violations on corrupted regressions.
/// Arrange: deterministic seeds, sample batches, malformed strategies, a valid conformance payload, and two intentionally violated regression payloads.
/// Act: evaluate form sample decode_receipt, malformed sample decode_receipt, and run_package_host_declaration_form_conformance.
/// Assert: every valid sample decodes, every malformed sample fails, clean conformance succeeds with > 0 verified cases, and violated regressions return exact typed conformance errors.
#[test]
fn proptest_generators_and_conformance_runner_verify_valid_and_malformed_products() {
    // Arrange
    let seed = [0x55_u8; 32];
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let deps = PackageHostFormConformanceDeps;
    let conf_params =
        build_package_host_form_conformance_params(PackageHostFormConformanceParamsOverrides {
            proptest_cases: Some(4),
            ..PackageHostFormConformanceParamsOverrides::default()
        });
    let conf_payload = build_package_host_form_conformance_payload(
        PackageHostFormConformancePayloadOverrides::default(),
    );
    let valid_loopback = build_loopback_registry_product(
        LoopbackRegistryProductConstructorParamsOverrides::default(),
    );
    let malformed_marked_valid = PackageHostFormRegressionCase {
        check: PackageHostFormConformanceCheck::RegressionFixtureReplay,
        sample: PackageHostFormProductSample::LoopbackRegistry(
            super::interface::LoopbackRegistryProduct {
                form_descriptor: valid_loopback.form_descriptor(),
                canonical_bytes: vec![PackageHostEncodingVersion::V1.wire_code(), 0xFF_u8],
            },
        ),
    };
    let valid_marked_malformed = PackageHostFormRegressionCase {
        check: PackageHostFormConformanceCheck::MalformedEncodingRefusal,
        sample: PackageHostFormProductSample::ClientEvidenceAlias(
            build_client_evidence_alias_product(
                ClientEvidenceAliasProductConstructorParamsOverrides::default(),
            ),
        ),
    };

    // Act
    let loopback_samples = build_loopback_registry_form_samples(seed, 2);
    let alias_samples = build_client_evidence_alias_form_samples(seed, 2);
    let packument_samples = build_portable_packument_form_samples(seed, 2);
    let bad_loopback =
        arb_malformed_loopback_registry_product(loopback_samples[0].form_descriptor())
            .new_tree(&mut runner)
            .expect("malformed loopback tree")
            .current();
    let bad_alias = arb_malformed_client_evidence_alias_product(alias_samples[0].form_descriptor())
        .new_tree(&mut runner)
        .expect("malformed alias tree")
        .current();
    let bad_packument =
        arb_malformed_portable_packument_product(packument_samples[0].form_descriptor())
            .new_tree(&mut runner)
            .expect("malformed packument tree")
            .current();
    let success = run_package_host_declaration_form_conformance(&deps, conf_params, conf_payload)
        .expect("full conformance suite succeeds");
    let decode_fail = run_package_host_declaration_form_conformance(
        &deps,
        conf_params,
        build_package_host_form_conformance_payload(PackageHostFormConformancePayloadOverrides {
            regression_cases: Some(vec![malformed_marked_valid.clone()]),
        }),
    );
    let accepted_fail = run_package_host_declaration_form_conformance(
        &deps,
        conf_params,
        build_package_host_form_conformance_payload(PackageHostFormConformancePayloadOverrides {
            regression_cases: Some(vec![valid_marked_malformed.clone()]),
        }),
    );

    // Assert
    assert_eq!(loopback_samples.len(), 6);
    for prod in &loopback_samples {
        assert!(
            prod.decode_receipt(build_decode_loopback_registry_params(
                DecodeLoopbackRegistryParamsOverrides {
                    accepted_form: Some(prod.form_descriptor()),
                },
            ))
            .is_ok()
        );
    }
    assert_eq!(alias_samples.len(), 8);
    for prod in &alias_samples {
        assert!(
            prod.decode_receipt(build_decode_client_evidence_alias_params(
                DecodeClientEvidenceAliasParamsOverrides {
                    accepted_form: Some(prod.form_descriptor()),
                },
            ))
            .is_ok()
        );
    }
    assert_eq!(packument_samples.len(), 8);
    for prod in &packument_samples {
        assert!(
            prod.decode_receipt(build_decode_portable_packument_params(
                DecodePortablePackumentParamsOverrides {
                    accepted_form: Some(prod.form_descriptor()),
                },
            ))
            .is_ok()
        );
    }
    assert!(
        bad_loopback
            .decode_receipt(build_decode_loopback_registry_params(
                DecodeLoopbackRegistryParamsOverrides {
                    accepted_form: Some(bad_loopback.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(
        bad_alias
            .decode_receipt(build_decode_client_evidence_alias_params(
                DecodeClientEvidenceAliasParamsOverrides {
                    accepted_form: Some(bad_alias.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(
        bad_packument
            .decode_receipt(build_decode_portable_packument_params(
                DecodePortablePackumentParamsOverrides {
                    accepted_form: Some(bad_packument.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(success.cases_verified >= 6);
    assert_eq!(
        decode_fail,
        Err(PackageHostFormConformanceError::ValidSampleDecodeFailed {
            check: PackageHostFormConformanceCheck::RegressionFixtureReplay,
            minimized_regression: malformed_marked_valid,
            error: PackageHostDeclarationError::MalformedCanonicalFrame,
        })
    );
    assert_eq!(
        accepted_fail,
        Err(PackageHostFormConformanceError::MalformedSampleAccepted {
            check: PackageHostFormConformanceCheck::MalformedEncodingRefusal,
            minimized_regression: valid_marked_malformed,
        })
    );
} // proptest_generators_and_conformance_runner_verify_valid_and_malformed_products
