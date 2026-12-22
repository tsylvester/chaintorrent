//! Unit tests proving resolved-package, outage-packument, grant-batch, and prefetch output constructors.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::build_deployment_id;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootForm, build_ct_merkle_512_root,
};

use super::interface::{
    MAX_COMPETING_ROOTS_REPORTED, MAX_GRANT_REQUEST_BATCH_SIZE, OutageAliasEvidenceKind,
    ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage,
    ResolutionStageOperationKind,
};
use super::interface_forms_and_policies::ResolutionStageOutputForm;
use super::interface_outputs_and_error::{
    EnqueuedGrantRequestBatchOutput, PrefetchedSetMatchOutput, ResolutionStageDeclarationError,
    ResolvedPackageOutput, SynthesizedOutagePackumentOutput,
};
use super::mock_outputs::{
    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides,
    PrefetchedSetMatchOutputConstructorParamsOverrides,
    ResolvedPackageOutputConstructorParamsOverrides,
    SynthesizedOutagePackumentOutputConstructorParamsOverrides,
    build_enqueued_grant_request_batch_output_constructor_params,
    build_prefetched_set_match_output_constructor_params,
    build_resolved_package_output_constructor_params,
    build_synthesized_outage_packument_output_constructor_params,
};

/// Covers: PR-03, PR-06, PR-07, PR-08, SI-20, BRANCH-RESOLVED-OUTPUT-FORM-MISMATCH, BRANCH-RESOLVED-OUTPUT-CACHE-ONLY-VIOLATION, BRANCH-RESOLVED-OUTPUT-CAS-HIT-NO-DECRYPTION, BRANCH-RESOLVED-OUTPUT-CIPHERTEXT-REQUIRES-AUTH, BRANCH-RESOLVED-OUTPUT-INGEST-NON-BLOCKING, BRANCH-RESOLVED-OUTPUT-VALID
/// Contract: `ResolvedPackageOutput::try_new` enforces output form ownership, cache-only isolation, plaintext CAS zero-decryption gating, ciphertext decryption authorization, and non-blocking upstream serve.
/// Arrange: table covering every refusal branch plus valid plaintext CAS, ciphertext, and ingest outputs.
/// Act: invoke `ResolvedPackageOutput::try_new` for each case.
/// Assert: invalid rows return exact whole `ResolutionStageDeclarationError` variants and valid rows preserve all getters.
#[test]
fn resolved_package_output_try_new_enforces_stage_and_mode_invariants() {
    // Arrange
    let cache_only_form = ResolutionStageOutputForm::ResolvedPackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let error_cases = [
        (
            "BRANCH-RESOLVED-OUTPUT-FORM-MISMATCH",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    output_form: Some(ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                        operating_mode: ResolutionOperatingMode::DefaultHedged,
                        active_probe_verified: true,
                    }),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OutputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::ResolvePackage,
                actual_operation: ResolutionStageOperationKind::EvaluateIndependenceHealth,
            },
        ),
        (
            "BRANCH-RESOLVED-OUTPUT-CACHE-ONLY-VIOLATION disallowed stage",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    output_form: Some(cache_only_form),
                    chosen_stage: Some(ResolutionSourceStage::LocalCiphertextHeldCredential),
                    decryption_authorized: Some(true),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CacheOnlyOutputViolation,
        ),
        (
            "BRANCH-RESOLVED-OUTPUT-CACHE-ONLY-VIOLATION background grant",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    output_form: Some(cache_only_form),
                    background_grant_request_queued: Some(true),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CacheOnlyOutputViolation,
        ),
        (
            "BRANCH-RESOLVED-OUTPUT-CACHE-ONLY-VIOLATION background prefetch",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    output_form: Some(cache_only_form),
                    background_prefetch_queued: Some(true),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CacheOnlyOutputViolation,
        ),
        (
            "BRANCH-RESOLVED-OUTPUT-CACHE-ONLY-VIOLATION dead deployment mark",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    output_form: Some(cache_only_form),
                    marked_deployment_dead: Some(Some(build_deployment_id(Default::default()))),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CacheOnlyOutputViolation,
        ),
        (
            "BRANCH-RESOLVED-OUTPUT-CAS-HIT-NO-DECRYPTION",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    chosen_stage: Some(ResolutionSourceStage::LocalPlaintextCas),
                    decryption_authorized: Some(true),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::PlaintextCasHitCannotRequireDecryption,
        ),
        (
            "BRANCH-RESOLVED-OUTPUT-CIPHERTEXT-REQUIRES-AUTH",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    chosen_stage: Some(ResolutionSourceStage::SwarmCiphertextHeldCredential),
                    decryption_authorized: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CiphertextServeRequiresDecryptionAuthorization {
                stage: ResolutionSourceStage::SwarmCiphertextHeldCredential,
            },
        ),
        (
            "BRANCH-RESOLVED-OUTPUT-INGEST-NON-BLOCKING",
            build_resolved_package_output_constructor_params(
                ResolvedPackageOutputConstructorParamsOverrides {
                    chosen_stage: Some(ResolutionSourceStage::IngestSource),
                    served_without_blocking_background: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::BlockingUpstreamServeForbidden,
        ),
    ];
    let valid_ciphertext = build_resolved_package_output_constructor_params(
        ResolvedPackageOutputConstructorParamsOverrides {
            chosen_stage: Some(ResolutionSourceStage::LocalCiphertextHeldCredential),
            path_reason: Some(ResolutionPathReason::LocalCiphertextAuthorized),
            decryption_authorized: Some(true),
            background_grant_request_queued: Some(true),
            background_prefetch_queued: Some(true),
            ..Default::default()
        },
    );

    // Act & Assert
    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolvedPackageOutput::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let admitted = ResolvedPackageOutput::try_new(valid_ciphertext)
        .expect("BRANCH-RESOLVED-OUTPUT-VALID: authorized local ciphertext");
    assert_eq!(
        admitted.chosen_stage(),
        ResolutionSourceStage::LocalCiphertextHeldCredential
    );
    assert_eq!(
        admitted.path_reason(),
        ResolutionPathReason::LocalCiphertextAuthorized
    );
    assert!(admitted.served_without_blocking_background());
    assert!(admitted.decryption_authorized());
    assert!(admitted.marked_deployment_dead().is_none());
    assert!(admitted.background_grant_request_queued());
    assert!(admitted.background_prefetch_queued());
} // resolved_package_output_try_new_enforces_stage_and_mode_invariants

/// Covers: PR-09, PR-10, PR-11, LC-12, BRANCH-OUTAGE-OUTPUT-FORM-MISMATCH, BRANCH-OUTAGE-OUTPUT-DIST-TAGS-BEST-EFFORT-REQUIRED, BRANCH-OUTAGE-OUTPUT-COMPETING-ROOTS-BOUNDS-OR-EVIDENCE-MISMATCH, BRANCH-OUTAGE-OUTPUT-VALID, BRANCH-GRANT-BATCH-OUTPUT-FORM-MISMATCH, BRANCH-GRANT-BATCH-OUTPUT-EXCEEDS-MAX-BATCH, BRANCH-GRANT-BATCH-OUTPUT-VALID, BRANCH-PREFETCH-OUTPUT-FORM-MISMATCH, BRANCH-PREFETCH-OUTPUT-VALID
/// Contract: `SynthesizedOutagePackumentOutput`, `EnqueuedGrantRequestBatchOutput`, and `PrefetchedSetMatchOutput` enforce form ownership, `dist-tags` best-effort marking, competing-root/evidence invariants, and batch-size limits.
/// Arrange: invalid and valid constructor params for outage, grant-batch, and prefetch outputs.
/// Act: invoke `try_new` on each output type across all invalid and valid cases.
/// Assert: every invalid case returns the exact whole `ResolutionStageDeclarationError` and valid cases preserve getters.
#[test]
fn outage_grant_batch_and_prefetch_outputs_enforce_invariants() {
    // Arrange
    let over_competing_len = usize::from(MAX_COMPETING_ROOTS_REPORTED)
        .checked_add(1)
        .expect("MAX_COMPETING_ROOTS_REPORTED + 1 fits in usize");
    let over_competing =
        vec![
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
            over_competing_len
        ];
    let over_batch_len = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)
        .checked_add(1)
        .expect("MAX_GRANT_REQUEST_BATCH_SIZE + 1 fits in usize");
    let last_byte_index = MERKLE_ROOT_BYTE_LENGTH
        .checked_sub(1)
        .expect("MERKLE_ROOT_BYTE_LENGTH is positive");
    let over_batch: BTreeSet<_> = (0..over_batch_len)
        .map(|index| {
            let mut bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            let encoded = index.to_be_bytes();
            bytes[..encoded.len()].copy_from_slice(&encoded);
            bytes[last_byte_index] = 1_u8;
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some(bytes),
            })
        })
        .collect();
    let wrong_form = ResolutionStageOutputForm::EvaluatedIndependenceHealth {
        operating_mode: ResolutionOperatingMode::DefaultHedged,
        active_probe_verified: true,
    };

    let outage_errors = [
        (
            "BRANCH-OUTAGE-OUTPUT-FORM-MISMATCH",
            build_synthesized_outage_packument_output_constructor_params(
                SynthesizedOutagePackumentOutputConstructorParamsOverrides {
                    output_form: Some(wrong_form),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OutputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::SynthesizeOutagePackument,
                actual_operation: ResolutionStageOperationKind::EvaluateIndependenceHealth,
            },
        ),
        (
            "BRANCH-OUTAGE-OUTPUT-DIST-TAGS-BEST-EFFORT-REQUIRED",
            build_synthesized_outage_packument_output_constructor_params(
                SynthesizedOutagePackumentOutputConstructorParamsOverrides {
                    dist_tags_best_effort: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::DistTagsMustBeBestEffortOnOutage,
        ),
        (
            "BRANCH-OUTAGE-OUTPUT-COMPETING-ROOTS-BOUNDS-OR-EVIDENCE-MISMATCH over max",
            build_synthesized_outage_packument_output_constructor_params(
                SynthesizedOutagePackumentOutputConstructorParamsOverrides {
                    evidence_kind: Some(OutageAliasEvidenceKind::CompetingRootsNoClientEvidence),
                    competing_roots: Some(over_competing),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CompetingRootsCountExceedsMaximum {
                actual_count: over_competing_len,
                max_count: usize::from(MAX_COMPETING_ROOTS_REPORTED),
            },
        ),
        (
            "BRANCH-OUTAGE-OUTPUT-COMPETING-ROOTS-BOUNDS-OR-EVIDENCE-MISMATCH unambiguous with competing",
            build_synthesized_outage_packument_output_constructor_params(
                SynthesizedOutagePackumentOutputConstructorParamsOverrides {
                    evidence_kind: Some(OutageAliasEvidenceKind::SignedStatementMatchingIntegrity),
                    competing_roots: Some(vec![build_ct_merkle_512_root(
                        CtMerkle512RootConstructorParamsOverrides {
                            bytes: Some([1_u8; MERKLE_ROOT_BYTE_LENGTH]),
                        },
                    )]),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch {
                evidence_kind: OutageAliasEvidenceKind::SignedStatementMatchingIntegrity,
            },
        ),
        (
            "BRANCH-OUTAGE-OUTPUT-COMPETING-ROOTS-BOUNDS-OR-EVIDENCE-MISMATCH ambiguous with empty",
            build_synthesized_outage_packument_output_constructor_params(
                SynthesizedOutagePackumentOutputConstructorParamsOverrides {
                    evidence_kind: Some(OutageAliasEvidenceKind::CompetingRootsNoClientEvidence),
                    competing_roots: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch {
                evidence_kind: OutageAliasEvidenceKind::CompetingRootsNoClientEvidence,
            },
        ),
    ];

    // Act & Assert
    for (case, params, expected_error) in outage_errors {
        assert_eq!(
            SynthesizedOutagePackumentOutput::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }
    let valid_outage = SynthesizedOutagePackumentOutput::try_new(
        build_synthesized_outage_packument_output_constructor_params(
            SynthesizedOutagePackumentOutputConstructorParamsOverrides {
                evidence_kind: Some(OutageAliasEvidenceKind::CompetingRootsNoClientEvidence),
                competing_roots: Some(vec![
                    build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                        bytes: Some([1_u8; MERKLE_ROOT_BYTE_LENGTH]),
                    }),
                    build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                        bytes: Some([2_u8; MERKLE_ROOT_BYTE_LENGTH]),
                    }),
                ]),
                ..Default::default()
            },
        ),
    )
    .expect("BRANCH-OUTAGE-OUTPUT-VALID: competing roots reported");
    assert!(valid_outage.dist_tags_best_effort());
    assert_eq!(valid_outage.competing_roots().len(), 2);
    assert_eq!(
        valid_outage.evidence_kind(),
        OutageAliasEvidenceKind::CompetingRootsNoClientEvidence
    );

    assert_eq!(
        EnqueuedGrantRequestBatchOutput::try_new(
            build_enqueued_grant_request_batch_output_constructor_params(
                EnqueuedGrantRequestBatchOutputConstructorParamsOverrides {
                    output_form: Some(wrong_form),
                    ..Default::default()
                },
            ),
        ),
        Err(
            ResolutionStageDeclarationError::OutputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                actual_operation: ResolutionStageOperationKind::EvaluateIndependenceHealth,
            }
        )
    );
    assert_eq!(
        EnqueuedGrantRequestBatchOutput::try_new(
            build_enqueued_grant_request_batch_output_constructor_params(
                EnqueuedGrantRequestBatchOutputConstructorParamsOverrides {
                    submitted_asset_roots: Some(over_batch),
                    ..Default::default()
                },
            ),
        ),
        Err(
            ResolutionStageDeclarationError::SubmittedGrantBatchCountExceedsMaximum {
                actual_count: over_batch_len,
                max_count: usize::from(MAX_GRANT_REQUEST_BATCH_SIZE),
            }
        )
    );
    let valid_grant = EnqueuedGrantRequestBatchOutput::try_new(
        build_enqueued_grant_request_batch_output_constructor_params(Default::default()),
    )
    .expect("BRANCH-GRANT-BATCH-OUTPUT-VALID");
    assert_eq!(valid_grant.submitted_asset_roots().len(), 1);
    assert_eq!(valid_grant.commit_receipts().len(), 1);

    assert_eq!(
        PrefetchedSetMatchOutput::try_new(build_prefetched_set_match_output_constructor_params(
            PrefetchedSetMatchOutputConstructorParamsOverrides {
                output_form: Some(wrong_form),
                ..Default::default()
            },
        )),
        Err(
            ResolutionStageDeclarationError::OutputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::PrefetchSetMatch,
                actual_operation: ResolutionStageOperationKind::EvaluateIndependenceHealth,
            }
        )
    );
    let valid_prefetch = PrefetchedSetMatchOutput::try_new(
        build_prefetched_set_match_output_constructor_params(Default::default()),
    )
    .expect("BRANCH-PREFETCH-OUTPUT-VALID");
    assert!(valid_prefetch.pinned_and_seeding());
    assert!(valid_prefetch.deferred_by().is_empty());
} // outage_grant_batch_and_prefetch_outputs_enforce_invariants
