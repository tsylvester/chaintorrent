//! Unit tests for `CasCachePolicyReport` and `CasCommittedArtifact` validation and projections in [`super`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, DecodeMerkleRootParams, MerkleCodecKind,
    MerkleRootForm, MerkleRootProductConstructorParamsOverrides, arb_malformed_merkle_root_product,
    build_ct_merkle_512_root, build_merkle_root_product,
};

use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasQuotaBytesConstructorParamsOverrides,
    CasQuotaFormDescriptor, CasQuotaMode, CasSymlinkPolicyForm, MAX_CAS_TARBALL_BYTE_LENGTH,
    build_cas_quota_bytes,
};

use super::interface::{
    CAS_HIT_RATE_BASIS_POINTS_SCALE, CasPortValidationError, MAX_CAS_EVICTION_WARNING_RECORDS,
};
use super::mock::{
    CasCachePolicyReportOverrides, CasCommittedArtifactOverrides, build_cas_cache_policy_report,
    build_cas_committed_artifact, build_cas_eviction_warning_record,
};

fn sample_strategy<S: Strategy>(strategy: S) -> Result<S::Value, String> {
    let mut runner = TestRunner::deterministic();
    strategy
        .new_tree(&mut runner)
        .map(|tree| tree.current())
        .map_err(|reason| reason.to_string())
}

/// Covers: PR-04, PR-05, BRANCH-HIT-RATE-EMPTY-TRAFFIC, BRANCH-HIT-RATE-BASIS-POINTS-COMPUTED, BRANCH-CACHE-POLICY-VALIDATE-WARNING-BOUNDS-OR-FLAG, BRANCH-CACHE-POLICY-VALIDATE-PIN-OR-BYTE-PARTITION, BRANCH-CACHE-POLICY-VALIDATE-QUOTA-HEADROOM, BRANCH-CACHE-POLICY-VALIDATE-VALID
/// Contract: CasCachePolicyReport computes None on zero traffic and overflow-free integer basis points on non-zero traffic, refuses warning/pin/byte-partition/quota-headroom violations, and admits valid reports with canonical form_descriptor.
/// Arrange: zero-traffic, overflow-safe u64::MAX-hit, warning-oversized/disabled/exceeds-evicted, bad-pin/bad-byte-partition, bad-headroom, and valid BoundedBytes/UnboundedRetention reports.
/// Act: evaluate hit_rate_basis_points, form_descriptor, and validate across every fixture.
/// Assert: hit rates equal None, 10_000, and 5_000; every invalid report returns its exact CasPortValidationError; valid reports return Ok(()) and compliant form_descriptor.
#[test]
fn cache_policy_report_hit_rate_and_validation_enforce_all_invariants() {
    // Arrange
    let zero_traffic = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        hit_count: Some(0),
        miss_count: Some(0),
        ..Default::default()
    });
    let max_hits = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        hit_count: Some(u64::MAX),
        miss_count: Some(0),
        ..Default::default()
    });
    let half_hits = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        hit_count: Some(u64::MAX),
        miss_count: Some(u64::MAX),
        ..Default::default()
    });
    let warn_record = build_cas_eviction_warning_record(Default::default());
    let oversized_warnings = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        evicted_artifact_count: Some(10_000),
        eviction_warnings: Some(vec![
            warn_record;
            MAX_CAS_EVICTION_WARNING_RECORDS.saturating_add(1)
        ]),
        ..Default::default()
    });
    let disabled_warnings_lru = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        exposes_eviction_warnings: Some(false),
        eviction_form: Some(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        ..Default::default()
    });
    let disabled_warnings_active = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        exposes_eviction_warnings: Some(false),
        eviction_form: Some(CasEvictionFormDescriptor::RefuseOnQuotaExceeded),
        evicted_artifact_count: Some(1),
        eviction_warnings: Some(vec![warn_record]),
        ..Default::default()
    });
    let warnings_exceed_evicted = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        evicted_artifact_count: Some(0),
        eviction_warnings: Some(vec![warn_record]),
        ..Default::default()
    });
    let pinned_exceeds_retained = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        retained_artifact_count: Some(1),
        pinned_artifact_count: Some(2),
        active_project_pin_count: Some(2),
        ..Default::default()
    });
    let active_pins_below_pinned = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        retained_artifact_count: Some(2),
        pinned_artifact_count: Some(2),
        active_project_pin_count: Some(1),
        ..Default::default()
    });
    let byte_partition_mismatch = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        retained_plaintext_bytes: Some(4_096),
        pinned_plaintext_bytes: Some(1_024),
        unpinned_evictable_bytes: Some(1_024),
        ..Default::default()
    });
    let unbounded_with_headroom = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        quota_form: Some(CasQuotaFormDescriptor::UnboundedRetention),
        available_quota_headroom_bytes: Some(Some(1_024)),
        ..Default::default()
    });
    let ceiling = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(10_000),
    });
    let bounded_wrong_headroom = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: ceiling,
        }),
        retained_plaintext_bytes: Some(4_096),
        unpinned_evictable_bytes: Some(4_096),
        available_quota_headroom_bytes: Some(Some(5_000)),
        ..Default::default()
    });
    let valid_bounded = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: ceiling,
        }),
        retained_artifact_count: Some(2),
        retained_plaintext_bytes: Some(4_096),
        available_quota_headroom_bytes: Some(Some(5_904)),
        pinned_artifact_count: Some(1),
        pinned_plaintext_bytes: Some(2_048),
        unpinned_evictable_bytes: Some(2_048),
        active_project_pin_count: Some(2),
        evicted_artifact_count: Some(1),
        eviction_warnings: Some(vec![warn_record]),
        cross_project_shared_artifact_count: Some(1),
        ..Default::default()
    });

    // Act
    let zero_rate = zero_traffic.hit_rate_basis_points();
    let max_rate = max_hits.hit_rate_basis_points();
    let half_rate = half_hits.hit_rate_basis_points();
    let oversized_res = oversized_warnings.validate();
    let disabled_lru_res = disabled_warnings_lru.validate();
    let disabled_active_res = disabled_warnings_active.validate();
    let exceed_evicted_res = warnings_exceed_evicted.validate();
    let pinned_exceeds_res = pinned_exceeds_retained.validate();
    let active_below_res = active_pins_below_pinned.validate();
    let byte_partition_res = byte_partition_mismatch.validate();
    let unbounded_headroom_res = unbounded_with_headroom.validate();
    let bounded_headroom_res = bounded_wrong_headroom.validate();
    let valid_res = valid_bounded.validate();
    let desc = valid_bounded.form_descriptor();

    // Assert
    assert_eq!(zero_rate, None);
    assert_eq!(max_rate, Some(CAS_HIT_RATE_BASIS_POINTS_SCALE));
    assert_eq!(half_rate, Some(5_000));
    assert_eq!(
        oversized_res,
        Err(CasPortValidationError::EvictionWarningCountExceedsMaximum {
            actual_count: MAX_CAS_EVICTION_WARNING_RECORDS.saturating_add(1),
            max_count: MAX_CAS_EVICTION_WARNING_RECORDS,
        })
    );
    assert_eq!(
        disabled_lru_res,
        Err(CasPortValidationError::EvictionWarningsDisabledWithActiveWarnings)
    );
    assert_eq!(
        disabled_active_res,
        Err(CasPortValidationError::EvictionWarningsDisabledWithActiveWarnings)
    );
    assert_eq!(
        exceed_evicted_res,
        Err(
            CasPortValidationError::EvictionWarningCountExceedsEvictedCount {
                warning_count: 1,
                evicted_artifact_count: 0,
            }
        )
    );
    assert_eq!(
        pinned_exceeds_res,
        Err(CasPortValidationError::InvalidCachePolicyPinAccounting)
    );
    assert_eq!(
        active_below_res,
        Err(CasPortValidationError::InvalidCachePolicyPinAccounting)
    );
    assert_eq!(
        byte_partition_res,
        Err(CasPortValidationError::CachePolicyBytePartitionMismatch {
            retained_bytes: 4_096,
            pinned_bytes: 1_024,
            unpinned_bytes: 1_024,
        })
    );
    assert_eq!(
        unbounded_headroom_res,
        Err(CasPortValidationError::QuotaHeadroomMismatch)
    );
    assert_eq!(
        bounded_headroom_res,
        Err(CasPortValidationError::QuotaHeadroomMismatch)
    );
    assert_eq!(valid_res, Ok(()));
    assert_eq!(desc.quota_mode, CasQuotaMode::BoundedBytes);
    assert_eq!(desc.symlink_policy, CasSymlinkPolicyForm::ZeroSymlinks);
    assert_eq!(
        desc.ciphertext_isolation,
        CasCiphertextIsolationForm::IndependentFromSeedHostObligations
    );
    assert!(desc.exposes_eviction_warnings);
} // cache_policy_report_hit_rate_and_validation_enforce_all_invariants

/// Covers: PR-04, BRANCH-COMMITTED-ARTIFACT-REJECT-TARBALL-LENGTH-OR-ROOT, BRANCH-COMMITTED-ARTIFACT-VALID
/// Contract: CasCommittedArtifact::validate_receipt refuses oversized tarball length, root form mismatch, malformed root encoding, and decoded-root disagreement with verified_root, and admits aligned artifacts.
/// Arrange: valid CasCommittedArtifact plus oversized, EvmAbi-mismatched, malformed-encoding, and distinct-verified-root artifacts.
/// Act: evaluate validate_receipt on all five artifacts.
/// Assert: each invalid artifact returns its exact CasPortValidationError and the valid artifact returns Ok(()).
#[test]
fn committed_artifact_validate_receipt_checks_length_form_encoding_and_root_match()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let valid = build_cas_committed_artifact(Default::default());
    let oversized = build_cas_committed_artifact(CasCommittedArtifactOverrides {
        tarball_byte_length: Some(MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1)),
        ..Default::default()
    });
    let wrong_form_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        view: None,
    });
    let form_mismatch = build_cas_committed_artifact(CasCommittedArtifactOverrides {
        committed_root: Some(wrong_form_root),
        ..Default::default()
    });
    let accepted_plain_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let malformed_root =
        sample_strategy(arb_malformed_merkle_root_product(accepted_plain_root_form))?;
    let expected_malformed_root_err = malformed_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: accepted_plain_root_form,
        })
        .expect_err("malformed generator emits invalid root encoding");
    let malformed = build_cas_committed_artifact(CasCommittedArtifactOverrides {
        committed_root: Some(malformed_root),
        ..Default::default()
    });
    let other_verified = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x99_u8; 64]),
    });
    let root_mismatch = build_cas_committed_artifact(CasCommittedArtifactOverrides {
        verified_root: Some(other_verified),
        ..Default::default()
    });

    // Act
    let valid_res = valid.validate_receipt();
    let oversized_res = oversized.validate_receipt();
    let form_mismatch_res = form_mismatch.validate_receipt();
    let malformed_res = malformed.validate_receipt();
    let root_mismatch_res = root_mismatch.validate_receipt();

    // Assert
    assert_eq!(valid_res, Ok(()));
    assert_eq!(
        oversized_res,
        Err(CasPortValidationError::TarballByteLengthExceedsMaximum {
            actual_bytes: MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1),
            max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
        })
    );
    assert_eq!(
        form_mismatch_res,
        Err(CasPortValidationError::CommittedRootFormMismatch {
            expected_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            actual_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        })
    );
    assert_eq!(
        malformed_res,
        Err(CasPortValidationError::MerkleCommitment(
            expected_malformed_root_err,
        ))
    );
    assert_eq!(
        root_mismatch_res,
        Err(
            CasPortValidationError::DecodedRootDoesNotMatchVerifiedRoot {
                expected_root: Box::new(other_verified),
                actual_root: Box::new(
                    build_ct_merkle_512_root(Default::default()).into_merkle_root()
                ),
            }
        )
    );
    Ok(())
} // committed_artifact_validate_receipt_checks_length_form_encoding_and_root_match
