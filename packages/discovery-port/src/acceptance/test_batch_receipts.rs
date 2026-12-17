//! Unit tests for pre-decode member-batch-receipt acceptance branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryStagePlanParamsOverrides,
    build_discovery_declaration, build_discovery_stage_plan_params,
};

use super::{
    AcceptDiscoveryDepsOverrides, AcceptDiscoveryParamsOverrides, AcceptDiscoveryPayloadOverrides,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryCompositionRefusal,
    DiscoveryMemberBatchReceiptDescriptorsOverrides, accept_discovery, build_accept_discovery_deps,
    build_accept_discovery_params, build_accept_discovery_payload,
    build_discovery_member_batch_receipt_descriptors,
};

/// Covers: IC-05, SW-02, BRANCH-BATCH-RECEIPT-UNEXPECTED-SOURCE-MEMBER
/// Contract: in DiscoveryAcceptanceMode::MemberBatchReceipt, accept_discovery refuses a batch attributed to a DiscoveryIdentifier absent from the evaluated member_output_forms map.
/// Arrange: SingleMember Dht declaration evaluated against a stage plan configuring {Dht, Tracker}, with a MemberBatchReceipt attributed to Tracker.
/// Act: invoke accept_discovery in MemberBatchReceipt mode with batch_receipt.member == Tracker.
/// Assert: returns Err(DiscoveryCompositionRefusal::UnexpectedBatchSourceMember { received_member: DiscoveryIdentifier::Tracker }).
#[test]
fn accept_discovery_refuses_batch_receipt_from_member_outside_evaluated_scope() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(dht_decl)),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let batch_receipt = build_discovery_member_batch_receipt_descriptors(
        DiscoveryMemberBatchReceiptDescriptorsOverrides {
            member: Some(DiscoveryIdentifier::Tracker),
            received_output_form: Some(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Tracker,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            ..DiscoveryMemberBatchReceiptDescriptorsOverrides::default()
        },
    );
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        mode: Some(DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt)),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::UnexpectedBatchSourceMember {
            received_member: DiscoveryIdentifier::Tracker,
        })
    );
} // accept_discovery_refuses_batch_receipt_from_member_outside_evaluated_scope

/// Covers: IC-05, SW-02, BS20, BRANCH-BATCH-RECEIPT-OUTPUT-FORM-MISMATCH
/// Contract: accept_discovery refuses a MemberBatchReceipt whose received_output_form differs from the member's computed DiscoveryMemberOutputForm.
/// Arrange: SingleMember Dht declaring ObservedUnfiltered emission policy, receiving a MemberBatchReceipt claiming GlobalUnicast output form.
/// Act: invoke accept_discovery in MemberBatchReceipt mode with mismatched received_output_form.
/// Assert: returns Err(MemberBatchOutputFormMismatch { member: Dht, expected_output_form: ObservedUnfiltered, received_output_form: GlobalUnicast }).
#[test]
fn accept_discovery_refuses_batch_receipt_with_mismatched_member_output_form() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let expected_output_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let received_output_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(dht_decl)),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let batch_receipt = build_discovery_member_batch_receipt_descriptors(
        DiscoveryMemberBatchReceiptDescriptorsOverrides {
            member: Some(DiscoveryIdentifier::Dht),
            received_output_form: Some(received_output_form),
            ..DiscoveryMemberBatchReceiptDescriptorsOverrides::default()
        },
    );
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        mode: Some(DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt)),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch {
            member: DiscoveryIdentifier::Dht,
            expected_output_form,
            received_output_form,
        })
    );
} // accept_discovery_refuses_batch_receipt_with_mismatched_member_output_form

/// Covers: IC-05, SW-02, BRANCH-BATCH-RECEIPT-EXCEEDS-EFFECTIVE-LIMIT
/// Contract: accept_discovery refuses a MemberBatchReceipt whose candidate count exceeds min(declaration.max_candidates_per_query(), stage_plan_params.max_candidates_per_source()).
/// Arrange: SingleMember Dht declaring max_candidates_per_query == 3 under a stage plan allowing max_candidates_per_source == 10, receiving 4 candidate descriptors.
/// Act: invoke accept_discovery in MemberBatchReceipt mode with 4 candidates against effective ceiling 3.
/// Assert: returns Err(MemberBatchExceedsEffectiveLimit { member: Dht, actual_count: 4, effective_limit: 3 }).
#[test]
fn accept_discovery_refuses_batch_receipt_exceeding_effective_member_candidate_limit() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        max_candidates_per_query: Some(3),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        max_candidates_per_source: Some(10),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let expected_candidate_form = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(dht_decl)),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let batch_receipt = build_discovery_member_batch_receipt_descriptors(
        DiscoveryMemberBatchReceiptDescriptorsOverrides {
            member: Some(DiscoveryIdentifier::Dht),
            received_candidate_forms: Some(vec![expected_candidate_form; 4]),
            ..DiscoveryMemberBatchReceiptDescriptorsOverrides::default()
        },
    );
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        mode: Some(DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt)),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
                member: DiscoveryIdentifier::Dht,
                actual_count: 4,
                effective_limit: 3,
            }
        )
    );
} // accept_discovery_refuses_batch_receipt_exceeding_effective_member_candidate_limit

/// Covers: IC-05, SW-02, BS20, BRANCH-BATCH-RECEIPT-CANDIDATE-FORM-MISMATCH
/// Contract: accept_discovery scans received_candidate_forms in observation order and refuses the initial CandidatePeerForm differing from expected_output_form.candidate_peer_form().
/// Arrange: SingleMember Dht (ObservedUnfiltered, limit 4) receiving [matching ObservedUnfiltered, offending GlobalUnicastAdmitted, offending EvmAbi].
/// Act: invoke accept_discovery in MemberBatchReceipt mode.
/// Assert: fails closed on the initial observation-order offender with Err(MemberBatchCandidateFormMismatch { member: Dht, expected_candidate_form, offending_candidate_form }).
#[test]
fn accept_discovery_refuses_initial_mismatched_candidate_form_in_batch_receipt() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        max_candidates_per_query: Some(4),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let output_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_candidate_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let first_offender = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let second_offender = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(dht_decl)),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let batch_receipt = build_discovery_member_batch_receipt_descriptors(
        DiscoveryMemberBatchReceiptDescriptorsOverrides {
            member: Some(DiscoveryIdentifier::Dht),
            received_output_form: Some(output_form),
            received_candidate_forms: Some(vec![
                expected_candidate_form,
                first_offender,
                second_offender,
            ]),
        },
    );
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        mode: Some(DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt)),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch {
                member: DiscoveryIdentifier::Dht,
                expected_candidate_form,
                offending_candidate_form: first_offender,
            }
        )
    );
} // accept_discovery_refuses_initial_mismatched_candidate_form_in_batch_receipt

/// Covers: IC-05, SW-02, BS20, BRANCH-ACCEPT-MEMBER-BATCH-RECEIPT
/// Contract: accept_discovery admits MemberBatchReceipt descriptors within 0..=effective_limit whose output form and every candidate form match the member's computed output form.
/// Arrange: SingleMember Dht (ObservedUnfiltered, effective ceiling 3) evaluated on an empty 0-candidate batch and a full 3-candidate batch of ObservedUnfiltered descriptors.
/// Act: invoke accept_discovery in MemberBatchReceipt mode on both batches.
/// Assert: both evaluations return Ok(DiscoveryAcceptedForms) with Dht ObservedUnfiltered member form, effective Dht candidate limit 3, and GlobalUnicast stage output form.
#[test]
fn accept_discovery_admits_empty_and_bounded_member_batch_receipts() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let output_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let candidate_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let cases = [
        ("empty_batch", Vec::new()),
        ("at_effective_ceiling_three", vec![candidate_form; 3]),
    ];

    for (case_name, candidates) in cases {
        let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
            identifier: Some(DiscoveryIdentifier::Dht),
            accepted_query_forms: Some(BTreeSet::from([query_form])),
            emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
            max_candidates_per_query: Some(3),
            ..DiscoveryDeclarationOverrides::default()
        });
        let stage_plan_params =
            build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
                configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
                max_candidates_per_source: Some(8),
                ..DiscoveryStagePlanParamsOverrides::default()
            });
        let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
            declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(dht_decl)),
            stage_plan_params: Some(stage_plan_params),
            ..AcceptDiscoveryParamsOverrides::default()
        });
        let batch_receipt = build_discovery_member_batch_receipt_descriptors(
            DiscoveryMemberBatchReceiptDescriptorsOverrides {
                member: Some(DiscoveryIdentifier::Dht),
                received_output_form: Some(output_form),
                received_candidate_forms: Some(candidates),
            },
        );
        let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
            query_form: Some(query_form),
            mode: Some(DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt)),
        });

        // Act
        let outcome = accept_discovery(&deps, params, payload);

        // Assert
        assert!(outcome.is_ok(), "case {case_name} must be admitted");
        if let Ok(accepted) = outcome {
            assert_eq!(
                accepted.member_output_forms.get(&DiscoveryIdentifier::Dht),
                Some(&output_form),
                "case {case_name} must preserve ObservedUnfiltered member output form"
            );
            assert_eq!(
                accepted
                    .effective_member_candidate_limits
                    .get(&DiscoveryIdentifier::Dht),
                Some(&3_usize),
                "case {case_name} must compute min(3, 8) == 3"
            );
            assert_eq!(
                accepted.stage_output_form,
                DiscoveryCandidatePeerSetForm::GlobalUnicast {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                "case {case_name} must project admitted GlobalUnicast stage output form"
            );
        }
    }
} // accept_discovery_admits_empty_and_bounded_member_batch_receipts
