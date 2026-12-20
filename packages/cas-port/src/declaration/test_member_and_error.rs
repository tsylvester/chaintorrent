//! Unit tests for [`super::CasMemberDeclaration`] and [`super::CasDeclarationError`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use super::interface::{
    CasCiphertextIsolationForm, CasCommitProvenanceKind, CasDeclarationDomain, CasDeclarationError,
    CasHitAccessBoundaryForm, CasMemberDeclaration, CasOperationDeclaration, CasOperationKind,
    CasProvenanceAcceptanceProfile, CasSymlinkPolicyForm,
};
use super::mock_declarations::{
    CasCohesiveMemberDeclarationParamsOverrides, CasMemberDeclarationConstructorParamsOverrides,
    CasOperationDeclarationConstructorParamsOverrides,
    build_cas_cohesive_member_declaration_params, build_cas_member_declaration_constructor_params,
    build_cas_operation_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PR-04, PR-05, PR-06, BRANCH-MEMBER-DECL-FROM-COHESIVE, BRANCH-MEMBER-DECL-TRY-NEW-VALID-AND-LOOKUP
/// Contract: CasMemberDeclaration::from_cohesive constructs compliant member declarations across all provenance profiles, try_new round-trips them, and operation_declaration resolves every CasOperationKind::ALL entry.
/// Arrange: cohesive member params across UpstreamOnly, AuthorizedDecryptionOnly, and UpstreamAndAuthorizedDecryption provenance profiles.
/// Act: construct each via from_cohesive, look up all eight operations via operation_declaration, and re-admit via try_new.
/// Assert: provenance and deployment-id sets match the profile, every operation_declaration matches supported_operations, and try_new returns Ok equal to from_cohesive.
#[test]
fn member_declaration_from_cohesive_and_try_new_round_trip_and_lookup() {
    // Arrange
    let profiles = [
        (
            CasProvenanceAcceptanceProfile::UpstreamOnly,
            BTreeSet::from([CasCommitProvenanceKind::PublicUpstreamIngest]),
            BTreeSet::new(),
        ),
        (
            CasProvenanceAcceptanceProfile::AuthorizedDecryptionOnly {
                primary_deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                additional_deployment_id_forms: BTreeSet::new(),
            },
            BTreeSet::from([CasCommitProvenanceKind::AuthorizedCiphertextDecryption]),
            BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64]),
        ),
        (
            CasProvenanceAcceptanceProfile::UpstreamAndAuthorizedDecryption {
                primary_deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                additional_deployment_id_forms: BTreeSet::new(),
            },
            BTreeSet::from([
                CasCommitProvenanceKind::PublicUpstreamIngest,
                CasCommitProvenanceKind::AuthorizedCiphertextDecryption,
            ]),
            BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64]),
        ),
    ];

    // Act & Assert
    for (profile, expected_prov, expected_dep_ids) in profiles {
        let member =
            CasMemberDeclaration::from_cohesive(build_cas_cohesive_member_declaration_params(
                CasCohesiveMemberDeclarationParamsOverrides {
                    provenance_profile: Some(profile),
                    ..Default::default()
                },
            ));
        assert_eq!(member.accepted_commit_provenance_kinds(), &expected_prov);
        assert_eq!(member.accepted_deployment_id_forms(), &expected_dep_ids);
        for op in CasOperationKind::ALL {
            assert_eq!(
                member.operation_declaration(op),
                member
                    .supported_operations()
                    .get(&op)
                    .expect("cohesive member covers every operation")
            );
        }
        let rebuilt =
            CasMemberDeclaration::try_new(build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_commit_provenance_kinds: Some(
                        member.accepted_commit_provenance_kinds().clone(),
                    ),
                    accepted_deployment_id_forms: Some(
                        member.accepted_deployment_id_forms().clone(),
                    ),
                    ..Default::default()
                },
            ));
        assert_eq!(rebuilt, Ok(member));
    }
} // member_declaration_from_cohesive_and_try_new_round_trip_and_lookup

/// Covers: PR-04, PR-05, PR-06, BRANCH-MEMBER-DECL-EMPTY-ACCEPTED-SETS, BRANCH-MEMBER-DECL-POLICY-INVARIANT-REFUSALS, BRANCH-MEMBER-DECL-MISSING-OR-MISMATCHED-OPERATION
/// Contract: CasMemberDeclaration::try_new refuses empty accepted sets, missing deployment-id forms, policy violations, non-public output custody, and missing or mismatched operations.
/// Arrange: constructor params violating each member-declaration refusal branch.
/// Act: invoke CasMemberDeclaration::try_new across every invalid case.
/// Assert: each case returns its exact expected CasDeclarationError variant.
#[test]
fn member_declaration_try_new_refuses_incomplete_or_non_compliant_declarations() {
    // Arrange
    let base = build_cas_member_declaration_constructor_params(Default::default());
    let mut missing_serve_hit: BTreeMap<CasOperationKind, CasOperationDeclaration> =
        base.supported_operations.clone();
    missing_serve_hit.remove(&CasOperationKind::ServeHit);

    let mut mismatched_ops = base.supported_operations;
    let pin_decl =
        build_cas_operation_declaration(CasOperationDeclarationConstructorParamsOverrides {
            operation: Some(CasOperationKind::PinProject),
            ..Default::default()
        });
    mismatched_ops.insert(CasOperationKind::CommitArtifact, pin_decl);

    let cases = [
        (
            "empty_root_forms",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_root_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::EmptyAcceptedRootForms,
        ),
        (
            "empty_pin_forms",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_pin_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::EmptyAcceptedPinForms,
        ),
        (
            "empty_quota_modes",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_quota_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::EmptyAcceptedQuotaModes,
        ),
        (
            "empty_eviction_forms",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_eviction_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::EmptyAcceptedEvictionForms,
        ),
        (
            "empty_provenance_kinds",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_commit_provenance_kinds: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::EmptyAcceptedCommitProvenanceKinds,
        ),
        (
            "missing_deployment_id_forms",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_deployment_id_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::MissingAcceptedDeploymentIdForms,
        ),
        (
            "symlinks_permitted",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    accepted_symlink_policy: Some(CasSymlinkPolicyForm::SymlinksPermitted),
                    ..Default::default()
                },
            ),
            CasDeclarationError::SymlinksNotPermittedOnCasMember,
        ),
        (
            "ciphertext_store_coupled",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    ciphertext_isolation: Some(
                        CasCiphertextIsolationForm::SharedWithCiphertextStore,
                    ),
                    ..Default::default()
                },
            ),
            CasDeclarationError::CiphertextStoreCouplingRefused,
        ),
        (
            "remote_or_auth_hit_refused",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    hit_access_boundary: Some(
                        CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
                    ),
                    ..Default::default()
                },
            ),
            CasDeclarationError::RemoteOrAuthOnCasHitRefused,
        ),
        (
            "non_public_output_custody",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    output_slot_custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                    ..Default::default()
                },
            ),
            CasDeclarationError::NonPublicOutputSlotCustodyRefused {
                actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            },
        ),
        (
            "missing_cohesive_operation",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    supported_operations: Some(missing_serve_hit),
                    ..Default::default()
                },
            ),
            CasDeclarationError::MissingCohesiveOperation {
                missing_operation: CasOperationKind::ServeHit,
            },
        ),
        (
            "mismatched_operation_kind",
            build_cas_member_declaration_constructor_params(
                CasMemberDeclarationConstructorParamsOverrides {
                    supported_operations: Some(mismatched_ops),
                    ..Default::default()
                },
            ),
            CasDeclarationError::MismatchedOperationDeclarationKind {
                key_operation: CasOperationKind::CommitArtifact,
                declared_operation: CasOperationKind::PinProject,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_err) in cases {
        assert_eq!(
            CasMemberDeclaration::try_new(params),
            Err(expected_err),
            "{case_name}: unexpected try_new result"
        );
    }
} // member_declaration_try_new_refuses_incomplete_or_non_compliant_declarations

/// Covers: PR-04, PR-05, PR-06, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: CasDeclarationError is Send + Sync + 'static, formats non-empty secret-free Display text for every variant, and returns Some(inner) via Error::source only on SecretWrapper and IdempotencyPrimitive.
/// Arrange: all thirty-three CasDeclarationError variants.
/// Act: format each variant via Display and inspect std::error::Error::source with downcasting on wrapped variants.
/// Assert: every Display message is non-empty, SecretWrapper and IdempotencyPrimitive downcast to their exact wrapped errors, and every local variant returns None from source().
#[test]
fn declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<CasDeclarationError>();
    let secret_err = CasDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let idem_err = CasDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::ZeroInputFingerprintDigest,
    );
    let local_variants = [
        CasDeclarationError::UnknownBoundarySpelling {
            domain: CasDeclarationDomain::Identifier,
        },
        CasDeclarationError::UnknownWireCode {
            domain: CasDeclarationDomain::OperationKind,
            wire_code: 99,
        },
        CasDeclarationError::NonPlaintextPublicCtMerkle512RootForm {
            actual_form: MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        CasDeclarationError::AllZeroProjectPinId,
        CasDeclarationError::ZeroQuotaByteCeiling,
        CasDeclarationError::ZeroMaxTarballByteLength,
        CasDeclarationError::MaxTarballByteLengthExceedsCeiling {
            declared_bytes: 2_000_000_000,
            max_bytes: 1_073_741_824,
        },
        CasDeclarationError::SecretSingleUseFormForbiddenInCas {
            actual_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 32,
                },
            },
        },
        CasDeclarationError::SingleUseByteLengthOutOfBounds {
            declared_byte_length: 0,
            min_byte_length: 1,
            max_byte_length: 8_388_608,
        },
        CasDeclarationError::FingerprintContextExceedsMaximum {
            actual_byte_length: 40_000,
            max_byte_length: 32_768,
        },
        CasDeclarationError::TranscriptLengthOverflow,
        CasDeclarationError::ReadOnlyOperationDeclaresIrreversibleMetadata {
            operation: CasOperationKind::ServeHit,
        },
        CasDeclarationError::IrreversibleOperationMissingFinalityModes {
            operation: CasOperationKind::CommitArtifact,
        },
        CasDeclarationError::IrreversibleOperationMissingExecutionScopes {
            operation: CasOperationKind::CommitArtifact,
        },
        CasDeclarationError::InvalidOperationFinalityModes {
            operation: CasOperationKind::FinalizeCommit,
        },
        CasDeclarationError::InvalidOperationExecutionScopes {
            operation: CasOperationKind::CompensateCommit,
        },
        CasDeclarationError::PostEffectRefusalRequiresCompensableFinality {
            operation: CasOperationKind::PinProject,
        },
        CasDeclarationError::InvalidOutputSlotCombination {
            operation: CasOperationKind::CommitArtifact,
        },
        CasDeclarationError::InvalidOutputInheritanceSet {
            operation: CasOperationKind::CommitArtifact,
        },
        CasDeclarationError::EmptyAcceptedRootForms,
        CasDeclarationError::EmptyAcceptedPinForms,
        CasDeclarationError::EmptyAcceptedQuotaModes,
        CasDeclarationError::EmptyAcceptedEvictionForms,
        CasDeclarationError::EmptyAcceptedCommitProvenanceKinds,
        CasDeclarationError::MissingAcceptedDeploymentIdForms,
        CasDeclarationError::SymlinksNotPermittedOnCasMember,
        CasDeclarationError::CiphertextStoreCouplingRefused,
        CasDeclarationError::RemoteOrAuthOnCasHitRefused,
        CasDeclarationError::NonPublicOutputSlotCustodyRefused {
            actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        CasDeclarationError::MissingCohesiveOperation {
            missing_operation: CasOperationKind::ServeHit,
        },
        CasDeclarationError::MismatchedOperationDeclarationKind {
            key_operation: CasOperationKind::CommitArtifact,
            declared_operation: CasOperationKind::PinProject,
        },
    ];

    // Act
    let secret_display = secret_err.to_string();
    let secret_source = secret_err
        .source()
        .and_then(|err| err.downcast_ref::<SecretWrapperError>());
    let idem_display = idem_err.to_string();
    let idem_source = idem_err
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyPrimitiveError>());

    // Assert
    assert!(!secret_display.is_empty());
    assert_eq!(secret_source, Some(&SecretWrapperError::EmptyDigestKey));
    assert!(!idem_display.is_empty());
    assert_eq!(
        idem_source,
        Some(&IdempotencyPrimitiveError::ZeroInputFingerprintDigest)
    );
    for variant in local_variants {
        let text = variant.to_string();
        assert!(!text.is_empty(), "empty Display for {variant:?}");
        assert!(
            variant.source().is_none(),
            "local variant {variant:?} must return None from source()"
        );
    }
} // declaration_error_display_and_source_cover_all_variants
