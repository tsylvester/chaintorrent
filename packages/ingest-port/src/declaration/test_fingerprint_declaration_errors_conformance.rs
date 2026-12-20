//! Unit tests covering product fingerprinting and [`IngestMemberDeclaration`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyPrimitiveError, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    IngestDeclarationError, IngestIdentifier, IngestInputSlot, IngestMemberDeclaration,
    MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_ATTEMPTS, MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
    MIN_INGEST_DEADLINE_MILLIS,
};
use super::mock::{
    EscrowProvenanceProductConstructorParamsOverrides,
    IngestMemberDeclarationConstructorParamsOverrides, IngestProductFingerprintParamsOverrides,
    ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballProductConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_escrow_provenance_product,
    build_ingest_member_declaration, build_ingest_member_declaration_constructor_params,
    build_ingest_product_fingerprint_params, build_release_attestation_product,
    build_upstream_tarball_product, build_upstream_tarball_size_ceiling,
};

/// Covers: FF-01, PC-02, BRANCH-PRODUCT-FINGERPRINT-CONTEXT-OR-TRANSCRIPT-REFUSAL, BRANCH-PRODUCT-FINGERPRINT-SECRET-OR-IDEMPOTENCY-REFUSAL, BRANCH-PRODUCT-FINGERPRINT-SUCCESS
/// Contract: product fingerprint refuses oversized context and empty digest keys while producing deterministic, descriptor-separating, secret-sensitive InputFingerprints across all three products.
/// Arrange: valid UpstreamTarballProduct, ReleaseAttestationProduct, EscrowProvenanceProduct, a SecretWrapper, oversized context, and empty digest key.
/// Act: invoke fingerprint across valid, secret-bound, oversized-context, and empty-key inputs.
/// Assert: exact refusal variants on invalid inputs and deterministic distinct fingerprints across products, descriptors, and secret presence.
#[test]
fn product_fingerprint_enforces_bounds_and_separates_descriptors_and_secrets() {
    // Arrange
    let tarball =
        build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides::default());
    let attestation = build_release_attestation_product(
        ReleaseAttestationProductConstructorParamsOverrides::default(),
    );
    let escrow = build_escrow_provenance_product(
        EscrowProvenanceProductConstructorParamsOverrides::default(),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let oversized_context = vec![0xAA_u8; MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES + 1];

    // Act
    let fp_tarball_pub = tarball
        .fingerprint(build_ingest_product_fingerprint_params(
            None,
            IngestProductFingerprintParamsOverrides::default(),
        ))
        .expect("public tarball fingerprint succeeds");
    let fp_tarball_sec = tarball
        .fingerprint(build_ingest_product_fingerprint_params(
            Some(&secret),
            IngestProductFingerprintParamsOverrides::default(),
        ))
        .expect("secret-bound tarball fingerprint succeeds");
    let fp_att = attestation
        .fingerprint(build_ingest_product_fingerprint_params(
            None,
            IngestProductFingerprintParamsOverrides::default(),
        ))
        .expect("public attestation fingerprint succeeds");
    let fp_escrow = escrow
        .fingerprint(build_ingest_product_fingerprint_params(
            None,
            IngestProductFingerprintParamsOverrides::default(),
        ))
        .expect("public escrow fingerprint succeeds");

    // Assert
    assert_ne!(fp_tarball_pub, fp_tarball_sec);
    assert_ne!(fp_tarball_pub, fp_att);
    assert_ne!(fp_att, fp_escrow);
    assert_eq!(
        tarball.fingerprint(build_ingest_product_fingerprint_params(
            None,
            IngestProductFingerprintParamsOverrides {
                context: Some(&oversized_context),
                ..IngestProductFingerprintParamsOverrides::default()
            },
        )),
        Err(IngestDeclarationError::FingerprintContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        tarball.fingerprint(build_ingest_product_fingerprint_params(
            Some(&secret),
            IngestProductFingerprintParamsOverrides {
                digest_key: Some(&[]),
                ..IngestProductFingerprintParamsOverrides::default()
            },
        )),
        Err(IngestDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        attestation.fingerprint(build_ingest_product_fingerprint_params(
            None,
            IngestProductFingerprintParamsOverrides {
                digest_key: Some(&[]),
                ..IngestProductFingerprintParamsOverrides::default()
            },
        )),
        Err(IngestDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        ))
    );
} // product_fingerprint_enforces_bounds_and_separates_descriptors_and_secrets

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-MEMBER-DECLARATION-LEAST-AUTHORITY-SINGLE-USE-REFUSAL, BRANCH-MEMBER-DECLARATION-BOUNDS-OR-POLICY-REFUSAL, BRANCH-MEMBER-DECLARATION-VALID-AND-EXECUTION-KEY
/// Contract: IngestMemberDeclaration refuses single-use slots, inverted ceilings/deadlines, bad retry/TLS/Option C1 policies, and incomplete sets, while admitting StageExecution/InnerFamilyCall and refusing SagaCompensation/SagaFinalizer keys.
/// Arrange: invalid single-use, ceiling, deadline, retry, TLS, Option C1, and incomplete declarations plus valid declaration and all four ExecutionIdempotencyScopeKind keys.
/// Act: invoke IngestMemberDeclaration::try_new, read-only posture accessors, and admits_execution_key.
/// Assert: exact refusal variants, read-only posture booleans, and exact admits_execution_key outcomes.
#[test]
fn member_declaration_enforces_least_authority_bounds_and_execution_keys() {
    // Arrange
    let forbidden_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let mut bad_single_use = BTreeMap::new();
    for slot in IngestInputSlot::ALL {
        bad_single_use.insert(slot, None);
    }
    bad_single_use.insert(IngestInputSlot::TarballFetchRequest, Some(forbidden_form));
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
    let decl = build_ingest_member_declaration(
        IngestMemberDeclarationConstructorParamsOverrides::default(),
    );

    // Assert
    assert!(!decl.performs_irreversible_effect());
    assert!(!decl.refusal_can_follow_irreversible_effect());
    assert!(decl.can_raise_post_admission_refusal());
    assert!(decl.admits_execution_key(&stage_key));
    assert!(decl.admits_execution_key(&inner_key));
    assert!(!decl.admits_execution_key(&comp_key));
    assert!(!decl.admits_execution_key(&fin_key));
    assert_eq!(decl.identifier(), IngestIdentifier::Npm);
    assert_eq!(decl.namespace(), PackageNamespaceIdentifier::Npm);

    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                declared_single_use_slot_forms: Some(bad_single_use),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot {
            slot: IngestInputSlot::TarballFetchRequest,
            forbidden_form,
        })
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                min_tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides {
                        max_bytes: Some(4_096),
                    },
                )),
                max_tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides {
                        max_bytes: Some(2_048),
                    },
                )),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(
            IngestDeclarationError::InvertedDeclarationTarballCeilingRange {
                min_bytes: 4_096,
                max_bytes: 2_048,
            }
        )
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                min_deadline_millis: Some(MIN_INGEST_DEADLINE_MILLIS - 1),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::DeadlineOutOfBounds {
            attempted_millis: MIN_INGEST_DEADLINE_MILLIS - 1,
            min_millis: MIN_INGEST_DEADLINE_MILLIS,
            max_millis: MAX_INGEST_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                min_deadline_millis: Some(5_000),
                max_deadline_millis: Some(1_000),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::InvertedDeclarationDeadlineRange {
            min_millis: 5_000,
            max_millis: 1_000,
        })
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                max_retry_attempts: Some(0),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::RetryAttemptsOutOfBounds {
            attempted_count: 0,
            max_count: MAX_INGEST_RETRY_ATTEMPTS,
        })
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                accepted_tls_profile_forms: Some(
                    [TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel]
                        .into_iter()
                        .collect()
                ),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::InvalidUpstreamTlsProfileForm {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                accepted_commitment_schemes: Some(
                    [CommitmentSchemeId::Blake3Bao1k].into_iter().collect()
                ),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                transient_retry_failures: Some(BTreeSet::new()),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::IncompleteMemberDeclaration)
    );
    assert_eq!(
        IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
            IngestMemberDeclarationConstructorParamsOverrides {
                can_raise_post_admission_refusal: Some(false),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::IncompleteMemberDeclaration)
    );
} // member_declaration_enforces_least_authority_bounds_and_execution_keys
