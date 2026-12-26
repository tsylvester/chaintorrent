//! Unit tests for [`super::admit_peers`] per-batch source-membership, expected member output-form, commitment-scheme inheritance, and per-source candidate-limit refusal branches.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProductConstructorParamsOverrides, SwarmCodecKind,
    arb_malformed_candidate_peer_product_for_form, build_candidate_peer_product,
};

use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryMemberCandidateBatchOverrides,
    DiscoveryMemberOutputForm, DiscoveryOutputSlot, DiscoveryStagePlanParamsOverrides,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParamsOverrides, build_refusal_discovery_error,
};

use super::{
    AdmitPeersDepsOverrides, AdmitPeersParamsOverrides, AdmitPeersPayloadOverrides, admit_peers,
    build_admit_peers_deps, build_admit_peers_params, build_admit_peers_payload,
};

/// Covers: SW-02@v3, BRANCH-BATCH-UNSELECTED-SOURCE-REFUSAL
/// Contract: when a candidate batch originates from a DiscoveryIdentifier absent from params.stage_plan.configured_sources(), admit_peers refuses ahead of form or candidate decoding with ValueRefusal (member: Some(source)) and UnselectedIdentifier.
/// Arrange: stage plan configuring {Dht, SeederMap}, one valid leading Dht batch, and a second batch emitted by unconfigured DiscoveryIdentifier::Local carrying a malformed candidate wire frame.
/// Act: invoke admit_peers with [dht_batch, local_unselected_batch].
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Local)) with UnselectedIdentifier { identifier: Local } before decoding Local's malformed candidate bytes.
#[test]
fn admit_peers_refuses_batch_from_unselected_discovery_source() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::SeederMap,
        ])),
        ..Default::default()
    });
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides::default());
    let local_output_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mut runner = TestRunner::deterministic();
    let malformed_local_candidate =
        arb_malformed_candidate_peer_product_for_form(local_output_form.candidate_peer_form())
            .new_tree(&mut runner)
            .expect("malformed candidate strategy produces sample")
            .current();
    let local_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(local_output_form),
            candidates: Some(vec![malformed_local_candidate]),
        });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides {
            stage_plan: Some(stage_plan),
            ..Default::default()
        }),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![dht_batch, local_batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Local)),
        detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
            identifier: DiscoveryIdentifier::Local,
        }),
    });
    assert_eq!(result, Err(expected_err));
} // admit_peers_refuses_batch_from_unselected_discovery_source

/// Covers: SW-02@v3, BRANCH-BATCH-EXPECTED-FORM-MISMATCH-REFUSAL
/// Contract: when params.expected_member_forms maps a configured DiscoveryIdentifier to an expected DiscoveryMemberOutputForm and a batch from that source carries a different output_form, admit_peers refuses ahead of candidate decoding with MemberCandidateBatch ReceiptFormRefusal.
/// Arrange: default stage plan configuring {Dht, Tracker, SeederMap}, expected_member_forms mapping Tracker to ObservedUnfiltered (CtMerkle512_4kV1, FieldFrame), and a Tracker batch carrying GlobalUnicast (CtMerkle512_4kV1, EvmAbi) with a malformed candidate frame.
/// Act: invoke admit_peers with the mismatched Tracker batch.
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Tracker)) carrying MemberCandidateBatch { slot: CandidatePeerSet, expected_form, received_form }.
#[test]
fn admit_peers_refuses_batch_disagreeing_with_expected_member_output_form() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let expected_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let received_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let mut runner = TestRunner::deterministic();
    let malformed_candidate =
        arb_malformed_candidate_peer_product_for_form(received_form.candidate_peer_form())
            .new_tree(&mut runner)
            .expect("malformed candidate strategy produces sample")
            .current();
    let tracker_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(received_form),
            candidates: Some(vec![malformed_candidate]),
        });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides {
            expected_member_forms: Some(BTreeMap::from([(
                DiscoveryIdentifier::Tracker,
                expected_form,
            )])),
            ..Default::default()
        }),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![tracker_batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Tracker)),
        detail: Some(DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form,
                received_form,
            },
        }),
    });
    assert_eq!(result, Err(expected_err));
} // admit_peers_refuses_batch_disagreeing_with_expected_member_output_form

/// Covers: SW-02@v3, BRANCH-BATCH-COMMITMENT-SCHEME-MISMATCH-REFUSAL
/// Contract: when a configured source's batch output_form carries a CommitmentSchemeId unequal to payload.query.query_form().scheme_id(), admit_peers refuses before candidate decoding with CandidateCommitmentSchemeMismatch.
/// Arrange: CtMerkle512_4kV1 query, default stage plan configuring {Dht, Tracker, SeederMap}, and a Dht batch carrying ObservedUnfiltered { source: Dht, scheme_id: Blake3Bao1k, codec_kind: FieldFrame } with a Blake3Bao1k candidate.
/// Act: invoke admit_peers on the cross-scheme batch.
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Dht)) carrying CandidateCommitmentSchemeMismatch { source: Dht, expected_scheme_id: CtMerkle512_4kV1, actual_scheme_id: Blake3Bao1k }.
#[test]
fn admit_peers_refuses_batch_with_commitment_scheme_mismatch_against_query() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let cross_scheme_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let cross_scheme_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(CandidatePeerForm::ObservedUnfiltered {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            ..Default::default()
        });
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(cross_scheme_form),
            candidates: Some(vec![cross_scheme_candidate]),
        });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![dht_batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Dht)),
        detail: Some(DiscoveryRefusalDetail::CandidateCommitmentSchemeMismatch {
            source: DiscoveryIdentifier::Dht,
            expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        }),
    });
    assert_eq!(result, Err(expected_err));
} // admit_peers_refuses_batch_with_commitment_scheme_mismatch_against_query

/// Covers: SW-02@v3, BRANCH-BATCH-SOURCE-CANDIDATE-LIMIT-EXCEEDED@v2
/// Contract: when a configured batch's candidate count exceeds params.stage_plan.max_candidates_per_source(), admit_peers refuses ahead of candidate byte decoding with ValueRefusal (member: Some(source)) and Declaration(MemberBatchExceedsSourceLimit).
/// Arrange: stage plan configuring default {Dht, Tracker, SeederMap} with max_candidates_per_source = 2, and a Dht batch holding 3 malformed candidate peer wrappers.
/// Act: invoke admit_peers on the 3-candidate batch.
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Dht)) with Declaration(MemberBatchExceedsSourceLimit { actual_count: 3, max_count: 2 }) and non-None Error::source().
#[test]
fn admit_peers_refuses_batch_exceeding_stage_per_source_candidate_limit() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        max_candidates_per_source: Some(2),
        ..Default::default()
    });
    let batch_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mut runner = TestRunner::deterministic();
    let malformed = arb_malformed_candidate_peer_product_for_form(batch_form.candidate_peer_form())
        .new_tree(&mut runner)
        .expect("malformed candidate strategy produces sample")
        .current();
    let oversized_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(batch_form),
            candidates: Some(vec![malformed.clone(), malformed.clone(), malformed]),
        });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides {
            stage_plan: Some(stage_plan),
            ..Default::default()
        }),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![oversized_batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Dht)),
        detail: Some(DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                actual_count: 3,
                max_count: 2,
            },
        )),
    });
    let err = result.expect_err("oversized per-source batch must be refused");
    assert_eq!(err, expected_err);
    assert!(err.source().is_some());
} // admit_peers_refuses_batch_exceeding_stage_per_source_candidate_limit
