//! Unit tests for closed-set derived `Ord` ordering, `DiscoveryCompositionRefusal` error traits, and `mock_accept_discovery` signature conformance in [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{CandidatePeerForm, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryOutputSlot,
    build_discovery_declaration,
};

use super::{
    AcceptDiscoveryDepsOverrides, AcceptDiscoveryFn, AcceptDiscoveryParamsOverrides,
    AcceptDiscoveryPayloadOverrides, DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode,
    DiscoveryAcceptedForms, DiscoveryCompositionRefusal,
    DiscoveryMemberBatchReceiptDescriptorsOverrides, DiscoveryQueryReceiptDescriptorsOverrides,
    DiscoveryReceivedEnvelopeForms, accept_discovery, build_accept_discovery_deps,
    build_accept_discovery_params, build_accept_discovery_payload,
    build_discovery_member_batch_receipt_descriptors, build_discovery_query_receipt_descriptors,
    mock_accept_discovery,
};

/// Covers: IC-05, SW-02, BS20, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord on DiscoveryAcceptanceDeclarations, DiscoveryReceivedEnvelopeForms, and DiscoveryAcceptanceMode orders strictly by declared variant order and then lexicographically by declared fields.
/// Arrange: one sample per variant in declared order plus single-field variations within each parameterized variant across all three closed-set enums.
/// Act: compare variant sequences and single-field pairs via Ord and PartialOrd.
/// Assert: every declared-order variant sequence is strictly ascending and every single-field variation orders by that field.
#[test]
fn closed_set_enums_order_by_declared_variant_and_field_lexicographically() {
    // Arrange
    let local_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        ..DiscoveryDeclarationOverrides::default()
    });
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        ..DiscoveryDeclarationOverrides::default()
    });
    let declarations_variants = [
        DiscoveryAcceptanceDeclarations::SingleMember(dht_decl.clone()),
        DiscoveryAcceptanceDeclarations::ConfiguredStage(BTreeMap::from([(
            DiscoveryIdentifier::Local,
            local_decl.clone(),
        )])),
    ];
    let single_member_lower = DiscoveryAcceptanceDeclarations::SingleMember(local_decl.clone());
    let single_member_higher = DiscoveryAcceptanceDeclarations::SingleMember(dht_decl.clone());
    let configured_lower = DiscoveryAcceptanceDeclarations::ConfiguredStage(BTreeMap::from([(
        DiscoveryIdentifier::Local,
        local_decl,
    )]));
    let configured_higher = DiscoveryAcceptanceDeclarations::ConfiguredStage(BTreeMap::from([(
        DiscoveryIdentifier::Dht,
        dht_decl,
    )]));

    let root_ct = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_bao = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let envelope_variants = [
        DiscoveryReceivedEnvelopeForms::Fresh {
            declared_query_form: root_bao,
            received_locator_forms: vec![root_bao.swarm_locator_form()],
        },
        DiscoveryReceivedEnvelopeForms::ResumeByKey,
    ];
    let fresh_lower_query = DiscoveryReceivedEnvelopeForms::Fresh {
        declared_query_form: root_ct,
        received_locator_forms: vec![root_ct.swarm_locator_form()],
    };
    let fresh_higher_query = DiscoveryReceivedEnvelopeForms::Fresh {
        declared_query_form: root_bao,
        received_locator_forms: vec![root_ct.swarm_locator_form()],
    };
    let fresh_shorter_locators = DiscoveryReceivedEnvelopeForms::Fresh {
        declared_query_form: root_ct,
        received_locator_forms: vec![root_ct.swarm_locator_form()],
    };
    let fresh_longer_locators = DiscoveryReceivedEnvelopeForms::Fresh {
        declared_query_form: root_ct,
        received_locator_forms: vec![root_ct.swarm_locator_form(), root_bao.swarm_locator_form()],
    };

    let query_receipt_stage =
        build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
            idempotency_scope: Some(IdempotencyScopeKind::StageExecution),
            ..DiscoveryQueryReceiptDescriptorsOverrides::default()
        });
    let query_receipt_inner =
        build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
            idempotency_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
            ..DiscoveryQueryReceiptDescriptorsOverrides::default()
        });
    let batch_receipt_dht = build_discovery_member_batch_receipt_descriptors(
        DiscoveryMemberBatchReceiptDescriptorsOverrides {
            member: Some(DiscoveryIdentifier::Dht),
            ..DiscoveryMemberBatchReceiptDescriptorsOverrides::default()
        },
    );
    let batch_receipt_tracker = build_discovery_member_batch_receipt_descriptors(
        DiscoveryMemberBatchReceiptDescriptorsOverrides {
            member: Some(DiscoveryIdentifier::Tracker),
            received_output_form: Some(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Dht,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            received_candidate_forms: Some(vec![CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }]),
        },
    );
    let mode_variants = [
        DiscoveryAcceptanceMode::PreRunFold,
        DiscoveryAcceptanceMode::QueryReceipt(query_receipt_inner.clone()),
        DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt_dht.clone()),
    ];

    // Act
    let declarations_ascending = declarations_variants[0] < declarations_variants[1];
    let envelope_ascending = envelope_variants[0] < envelope_variants[1];
    let mode_ascending = mode_variants[0] < mode_variants[1] && mode_variants[1] < mode_variants[2];

    // Assert
    assert!(declarations_ascending);
    assert!(single_member_lower < single_member_higher);
    assert!(configured_lower < configured_higher);
    assert!(envelope_ascending);
    assert!(fresh_lower_query < fresh_higher_query);
    assert!(fresh_shorter_locators < fresh_longer_locators);
    assert!(mode_ascending);
    assert!(
        DiscoveryAcceptanceMode::QueryReceipt(query_receipt_stage)
            < DiscoveryAcceptanceMode::QueryReceipt(query_receipt_inner)
    );
    assert!(
        DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt_dht)
            < DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt_tracker)
    );
} // closed_set_enums_order_by_declared_variant_and_field_lexicographically

/// Covers: IC-05, SW-02, BS16, BS20, BRANCH-SINGLE-MEMBER-UNCONFIGURED, BRANCH-SEEDER-MAP-MISSING-CHAIN-SERVICE-IN-FOLD, BRANCH-QUERY-RECEIPT-INVALID-IDEMPOTENCY-SCOPE, BRANCH-BATCH-RECEIPT-UNEXPECTED-SOURCE-MEMBER
/// Contract: DiscoveryCompositionRefusal returned by accept_discovery across declaration, chain-service, query-receipt, and batch-receipt refusal branches satisfies Error + Send + Sync + 'static, formats exact canonical secret-free Display diagnostics, and returns None from Error::source.
/// Arrange: compile-time Error + Send + Sync + 'static bound check plus four (params, payload, expected_refusal, expected_message) rows exercising BRANCH-SINGLE-MEMBER-UNCONFIGURED, BRANCH-SEEDER-MAP-MISSING-CHAIN-SERVICE-IN-FOLD, BRANCH-QUERY-RECEIPT-INVALID-IDEMPOTENCY-SCOPE, and BRANCH-BATCH-RECEIPT-UNEXPECTED-SOURCE-MEMBER.
/// Act: invoke accept_discovery(&deps, params, payload) on each row and inspect Display formatting and Error::source on the returned refusal.
/// Assert: DiscoveryCompositionRefusal satisfies Error + Send + Sync + 'static, each row returns Err(expected_refusal), each refusal formats to its exact expected Display string, and Error::source is None.
#[test]
fn composition_refusal_implements_display_error_and_thread_safety() {
    fn assert_thread_safe_error<T: Error + Send + Sync + 'static>() {}

    // Arrange
    assert_thread_safe_error::<DiscoveryCompositionRefusal>();
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let local_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        ..DiscoveryDeclarationOverrides::default()
    });
    let saga_run_receipt =
        build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
            idempotency_scope: Some(IdempotencyScopeKind::SagaRun),
            ..DiscoveryQueryReceiptDescriptorsOverrides::default()
        });
    let pex_batch_receipt = build_discovery_member_batch_receipt_descriptors(
        DiscoveryMemberBatchReceiptDescriptorsOverrides {
            member: Some(DiscoveryIdentifier::Pex),
            ..DiscoveryMemberBatchReceiptDescriptorsOverrides::default()
        },
    );
    let cases = [
        (
            "BRANCH-SINGLE-MEMBER-UNCONFIGURED",
            build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
                declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(local_decl)),
                ..AcceptDiscoveryParamsOverrides::default()
            }),
            build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default()),
            DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration {
                member: DiscoveryIdentifier::Local,
            },
            "discovery member local is absent from stage_plan_params.configured_sources()",
        ),
        (
            "BRANCH-SEEDER-MAP-MISSING-CHAIN-SERVICE-IN-FOLD",
            build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
                seeder_map_chain_service: Some(None),
                ..AcceptDiscoveryParamsOverrides::default()
            }),
            build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default()),
            DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms,
            "SeederMapChainServiceForms is required during PreRunFold when evaluating seeder_map",
        ),
        (
            "BRANCH-QUERY-RECEIPT-INVALID-IDEMPOTENCY-SCOPE",
            build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default()),
            build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
                mode: Some(DiscoveryAcceptanceMode::QueryReceipt(saga_run_receipt)),
                ..AcceptDiscoveryPayloadOverrides::default()
            }),
            DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope {
                actual_scope: IdempotencyScopeKind::SagaRun,
            },
            "discovery query receipt refuses idempotency scope saga_run",
        ),
        (
            "BRANCH-BATCH-RECEIPT-UNEXPECTED-SOURCE-MEMBER",
            build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default()),
            build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
                mode: Some(DiscoveryAcceptanceMode::MemberBatchReceipt(
                    pex_batch_receipt,
                )),
                ..AcceptDiscoveryPayloadOverrides::default()
            }),
            DiscoveryCompositionRefusal::UnexpectedBatchSourceMember {
                received_member: DiscoveryIdentifier::Pex,
            },
            "received member batch source pex lies outside evaluated declaration scope",
        ),
    ];

    for (case_name, params, payload, expected_refusal, expected_message) in cases {
        // Act
        let outcome = accept_discovery(&deps, params, payload);

        // Assert
        assert_eq!(outcome.clone(), Err(expected_refusal), "{case_name}");
        if let Err(refusal) = outcome {
            assert_eq!(refusal.to_string(), expected_message, "{case_name}");
            assert!(refusal.source().is_none(), "{case_name}");
        }
    }
} // composition_refusal_implements_display_error_and_thread_safety

/// Covers: IC-05, SW-02, BS16, BS20, BRANCH-ACCEPT-PRE-RUN-FOLD, BRANCH-SINGLE-MEMBER-UNCONFIGURED
/// Contract: accept_discovery and mock_accept_discovery both conform to AcceptDiscoveryFn; accept_discovery admits default built slots and refuses an unconfigured SingleMember Local override, while mock_accept_discovery returns default DiscoveryAcceptedForms even on refusal inputs.
/// Arrange: AcceptDiscoveryFn pointers bound to accept_discovery and mock_accept_discovery, default built deps, params, and payload slots, and an unconfigured SingleMember Local params override.
/// Act: invoke accept_fn on default slots and on unconfigured_params, and invoke mock_fn on unconfigured_params.
/// Assert: default_accepted and mock_outcome both equal the independent literal Ok(DiscoveryAcceptedForms) over {Dht, Tracker, SeederMap} with ceilings 256 and 1_280, while unconfigured_refused equals Err(UnconfiguredMemberDeclaration { member: Local }).
#[test]
fn mock_accept_discovery_conforms_to_accept_discovery_fn_signature() {
    // Arrange
    let accept_fn: AcceptDiscoveryFn = accept_discovery;
    let mock_fn: AcceptDiscoveryFn = mock_accept_discovery;
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let default_params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default());
    let default_payload =
        build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());
    let local_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        ..DiscoveryDeclarationOverrides::default()
    });
    let unconfigured_params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(local_decl)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let expected_query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let expected_accepted = DiscoveryAcceptedForms {
        input_slot: DiscoveryInputSlot::LocatorQuery,
        admitted_query_form: expected_query_form,
        inherited_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        parameter_set_digest_form: None,
        member_output_forms: BTreeMap::from([
            (
                DiscoveryIdentifier::Dht,
                DiscoveryMemberOutputForm::GlobalUnicast {
                    source: DiscoveryIdentifier::Dht,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            ),
            (
                DiscoveryIdentifier::Tracker,
                DiscoveryMemberOutputForm::GlobalUnicast {
                    source: DiscoveryIdentifier::Tracker,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            ),
            (
                DiscoveryIdentifier::SeederMap,
                DiscoveryMemberOutputForm::GlobalUnicast {
                    source: DiscoveryIdentifier::SeederMap,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            ),
        ]),
        effective_member_candidate_limits: BTreeMap::from([
            (DiscoveryIdentifier::Dht, 256),
            (DiscoveryIdentifier::Tracker, 256),
            (DiscoveryIdentifier::SeederMap, 256),
        ]),
        output_slot: DiscoveryOutputSlot::CandidatePeerSet,
        stage_output_form: DiscoveryCandidatePeerSetForm::GlobalUnicast {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        effective_aggregated_candidate_limit: 1_280,
    };

    // Act
    let default_accepted = accept_fn(&deps, default_params, default_payload.clone());
    let unconfigured_refused =
        accept_fn(&deps, unconfigured_params.clone(), default_payload.clone());
    let mock_outcome = mock_fn(&deps, unconfigured_params, default_payload);

    // Assert
    assert_eq!(default_accepted, Ok(expected_accepted.clone()));
    assert_eq!(
        unconfigured_refused,
        Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration {
            member: DiscoveryIdentifier::Local,
        })
    );
    assert_eq!(mock_outcome, Ok(expected_accepted));
} // mock_accept_discovery_conforms_to_accept_discovery_fn_signature
