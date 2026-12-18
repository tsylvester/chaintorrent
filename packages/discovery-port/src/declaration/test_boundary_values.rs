//! Unit tests proving `DiscoveryLocatorQuery`, `DiscoveryInvocationPayload`, `DiscoveryMemberCandidateBatch`, `DiscoveryCandidatePeerSet`, and `DiscoveryDeclarationError` invariants for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProductConstructorParamsOverrides, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorScope, build_candidate_peer_product, build_swarm_locator_product,
};

use super::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetConstructorParamsOverrides,
    DiscoveryCandidatePeerSetForm, DiscoveryCandidatePeerSetOverrides, DiscoveryDeclarationDomain,
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParamsOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParamsOverrides,
    DiscoveryMemberCandidateBatchOverrides, DiscoveryMemberOutputForm,
    EmptyDiscoveryCandidatePeerSetParamsOverrides,
    EmptyDiscoveryMemberCandidateBatchParamsOverrides, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, SingleDiscoveryLocatorQueryParamsOverrides,
    SingleDiscoveryMemberCandidateBatchParamsOverrides, build_discovery_candidate_peer_set,
    build_discovery_candidate_peer_set_constructor_params, build_discovery_invocation_payload,
    build_discovery_locator_query, build_discovery_locator_query_constructor_params,
    build_discovery_member_candidate_batch,
    build_discovery_member_candidate_batch_constructor_params,
    build_empty_discovery_candidate_peer_set_params,
    build_empty_discovery_member_candidate_batch_params,
    build_single_discovery_locator_query_params,
    build_single_discovery_member_candidate_batch_params,
};

/// Covers: BS20@v2, BRANCH-LOCATOR-QUERY-COUNT-OUT-OF-BOUNDS, BRANCH-LOCATOR-QUERY-FORM-OR-MULTI-HOMED-MISMATCH, BRANCH-LOCATOR-QUERY-VALID
/// Contract: DiscoveryLocatorQuery::try_new refuses empty or over-16 locator lists, primary locator form mismatches, and secondary multi-homed scope or scheme mismatches, while admitting valid multi-homed locator queries and wrapping them in DiscoveryInvocationPayload.
/// Arrange: empty, 17-item, wrong-primary-form, wrong-secondary-scope, and wrong-secondary-scheme locator lists alongside a valid 2-locator multi-homed DeploymentCiphertext query and Fresh/ResumeByKey invocation payloads.
/// Act: invoke DiscoveryLocatorQuery::try_new on each parameter set and construct DiscoveryInvocationPayload envelopes.
/// Assert: every invalid input fails with its exact DiscoveryDeclarationError variant, the valid multi-homed query preserves query_form and ordered locators, and both Fresh and ResumeByKey payloads carry their StageIdempotencyKey.
#[test]
fn discovery_locator_query_validates_bounds_primary_form_and_multi_homed_scope_and_scheme() {
    // Arrange
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let primary_swarm_form = query_form.swarm_locator_form();
    let primary_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(primary_swarm_form),
            view: None,
        });
    let secondary_compatible_form = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let secondary_compatible =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(secondary_compatible_form),
            view: None,
        });
    let wrong_primary_form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let wrong_primary =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(wrong_primary_form),
            view: None,
        });
    let wrong_scope_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let wrong_scope = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(wrong_scope_form),
        view: None,
    });
    let wrong_scheme_form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let wrong_scheme = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(wrong_scheme_form),
        view: None,
    });

    let empty_params = build_discovery_locator_query_constructor_params(
        DiscoveryLocatorQueryConstructorParamsOverrides {
            query_form: Some(query_form),
            locators: Some(Vec::new()),
        },
    );
    let too_many_params = build_discovery_locator_query_constructor_params(
        DiscoveryLocatorQueryConstructorParamsOverrides {
            query_form: Some(query_form),
            locators: Some(vec![primary_locator.clone(); 17]),
        },
    );
    let primary_mismatch_params = build_discovery_locator_query_constructor_params(
        DiscoveryLocatorQueryConstructorParamsOverrides {
            query_form: Some(query_form),
            locators: Some(vec![wrong_primary]),
        },
    );
    let scope_mismatch_params = build_discovery_locator_query_constructor_params(
        DiscoveryLocatorQueryConstructorParamsOverrides {
            query_form: Some(query_form),
            locators: Some(vec![primary_locator.clone(), wrong_scope]),
        },
    );
    let scheme_mismatch_params = build_discovery_locator_query_constructor_params(
        DiscoveryLocatorQueryConstructorParamsOverrides {
            query_form: Some(query_form),
            locators: Some(vec![primary_locator.clone(), wrong_scheme]),
        },
    );

    // Act
    let valid_query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: Some(vec![primary_locator.clone(), secondary_compatible.clone()]),
    });
    let fresh_payload = build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
        envelope: Some(DiscoveryInvocationEnvelope::Fresh(valid_query.clone())),
        ..Default::default()
    });
    let resume_payload = build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
        idempotency_key: Some(fresh_payload.idempotency_key),
        envelope: Some(DiscoveryInvocationEnvelope::ResumeByKey),
    });

    // Assert
    assert_eq!(
        DiscoveryLocatorQuery::try_new(empty_params),
        Err(DiscoveryDeclarationError::EmptyQueryLocators)
    );
    assert_eq!(
        DiscoveryLocatorQuery::try_new(too_many_params),
        Err(DiscoveryDeclarationError::TooManyQueryLocators {
            actual_count: 17,
            max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY,
        })
    );
    assert_eq!(
        DiscoveryLocatorQuery::try_new(primary_mismatch_params),
        Err(DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch {
            expected_form: primary_swarm_form,
            actual_form: wrong_primary_form,
        })
    );
    assert_eq!(
        DiscoveryLocatorQuery::try_new(scope_mismatch_params),
        Err(
            DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_form: wrong_scope_form,
            }
        )
    );
    assert_eq!(
        DiscoveryLocatorQuery::try_new(scheme_mismatch_params),
        Err(
            DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_form: wrong_scheme_form,
            }
        )
    );
    assert_eq!(valid_query.query_form(), query_form);
    assert_eq!(
        valid_query.locators(),
        &[primary_locator, secondary_compatible]
    );
    assert_eq!(
        fresh_payload.envelope,
        DiscoveryInvocationEnvelope::Fresh(valid_query)
    );
    assert_eq!(
        resume_payload.idempotency_key,
        fresh_payload.idempotency_key
    );
    assert_eq!(
        resume_payload.envelope,
        DiscoveryInvocationEnvelope::ResumeByKey
    );
} // discovery_locator_query_validates_bounds_primary_form_and_multi_homed_scope_and_scheme

/// Covers: SW-02@v2, BS16@v2, BRANCH-MEMBER-BATCH-INVALID, BRANCH-MEMBER-BATCH-VALID
/// Contract: DiscoveryMemberCandidateBatch::try_new refuses candidate counts over 256 and candidate form mismatches while admitting 0..=256 batches (including repeated observed endpoints) matching output_form.candidate_peer_form().
/// Arrange: an ObservedUnfiltered Tracker output form, matching and mismatched CandidatePeerProduct instances, an oversized 257-item vector, a mismatched-form vector, an empty batch, and a repeated-endpoint batch.
/// Act: invoke DiscoveryMemberCandidateBatch::try_new on all four parameter sets and read source(), output_form(), and candidates().
/// Assert: oversized and mismatched batches fail with MemberBatchExceedsSourceLimit and MemberCandidateFormMismatch, while empty and repeated-endpoint batches succeed and project DiscoveryIdentifier::Tracker.
#[test]
fn discovery_member_candidate_batch_enforces_source_limit_and_candidate_form_parity() {
    // Arrange
    let output_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_peer_form = output_form.candidate_peer_form();
    let matching_peer =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(expected_peer_form),
            view: None,
        });
    let wrong_peer_form = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mismatched_peer =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(wrong_peer_form),
            view: None,
        });

    let oversized_params = build_discovery_member_candidate_batch_constructor_params(
        DiscoveryMemberCandidateBatchConstructorParamsOverrides {
            output_form: Some(output_form),
            candidates: Some(vec![matching_peer.clone(); 257]),
        },
    );
    let mismatch_params = build_discovery_member_candidate_batch_constructor_params(
        DiscoveryMemberCandidateBatchConstructorParamsOverrides {
            output_form: Some(output_form),
            candidates: Some(vec![matching_peer.clone(), mismatched_peer]),
        },
    );

    // Act
    let empty_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(output_form),
            candidates: Some(Vec::new()),
        });
    let repeated_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(output_form),
            candidates: Some(vec![matching_peer.clone(), matching_peer.clone()]),
        });

    // Assert
    assert_eq!(
        DiscoveryMemberCandidateBatch::try_new(oversized_params),
        Err(DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
            actual_count: 257,
            max_count: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        })
    );
    assert_eq!(
        DiscoveryMemberCandidateBatch::try_new(mismatch_params),
        Err(DiscoveryDeclarationError::MemberCandidateFormMismatch {
            expected_form: expected_peer_form,
            actual_form: wrong_peer_form,
        })
    );
    assert_eq!(empty_batch.source(), DiscoveryIdentifier::Tracker);
    assert_eq!(empty_batch.output_form(), output_form);
    assert!(empty_batch.candidates().is_empty());
    assert_eq!(repeated_batch.source(), DiscoveryIdentifier::Tracker);
    assert_eq!(
        repeated_batch.candidates(),
        &[matching_peer.clone(), matching_peer]
    );
} // discovery_member_candidate_batch_enforces_source_limit_and_candidate_form_parity

fn assert_error_send_sync_static<E: Error + Send + Sync + 'static>() {}

/// Covers: SW-02@v2, BS16@v2, BRANCH-CANDIDATE-PEER-SET-INVALID, BRANCH-CANDIDATE-PEER-SET-VALID
/// Contract: DiscoveryCandidatePeerSet::try_new refuses candidate counts over 1280 and candidate form mismatches (including ObservedUnfiltered candidates) while admitting 0..=1280 admitted candidate sets and surfacing thread-safe source-free DiscoveryDeclarationError diagnostics.
/// Arrange: a GlobalUnicast stage output form, matching GlobalUnicastAdmitted and unaccepted ObservedUnfiltered CandidatePeerProduct values, an oversized 1281-item vector, and representative DiscoveryDeclarationError variants.
/// Act: invoke DiscoveryCandidatePeerSet::try_new on oversized, mismatched, empty, and max-capacity sets, and inspect Display and Error::source() on DiscoveryDeclarationError.
/// Assert: oversized and mismatched sets fail with AggregatedCandidateCountExceedsMaximum and AggregatedCandidateFormMismatch, valid sets preserve output_form, contributing_sources, and candidates, and DiscoveryDeclarationError is Send + Sync + 'static with Error::source() == None.
#[test]
fn discovery_candidate_peer_set_enforces_aggregated_ceiling_and_admitted_form_parity() {
    // Arrange
    assert_error_send_sync_static::<DiscoveryDeclarationError>();
    let output_form = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_peer_form = output_form.candidate_peer_form();
    let admitted_peer =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(expected_peer_form),
            view: None,
        });
    let unfiltered_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let unfiltered_peer =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(unfiltered_form),
            view: None,
        });

    let oversized_params = build_discovery_candidate_peer_set_constructor_params(
        DiscoveryCandidatePeerSetConstructorParamsOverrides {
            output_form: Some(output_form),
            contributing_sources: Some(BTreeSet::from([
                DiscoveryIdentifier::Dht,
                DiscoveryIdentifier::SeederMap,
            ])),
            candidates: Some(vec![admitted_peer.clone(); 1_281]),
        },
    );
    let mismatch_params = build_discovery_candidate_peer_set_constructor_params(
        DiscoveryCandidatePeerSetConstructorParamsOverrides {
            output_form: Some(output_form),
            contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
            candidates: Some(vec![unfiltered_peer]),
        },
    );
    let sources = BTreeSet::from([DiscoveryIdentifier::Dht, DiscoveryIdentifier::SeederMap]);

    // Act
    let empty_set = build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
        output_form: Some(output_form),
        contributing_sources: Some(BTreeSet::new()),
        candidates: Some(Vec::new()),
    });
    let max_candidates = vec![admitted_peer; MAX_AGGREGATED_CANDIDATE_PEERS];
    let max_set = build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
        output_form: Some(output_form),
        contributing_sources: Some(sources.clone()),
        candidates: Some(max_candidates.clone()),
    });
    let sample_errors = [
        DiscoveryDeclarationError::UnknownIdentifierName {
            domain: DiscoveryDeclarationDomain::MemberIdentifier,
            unrecognized_name: String::from("mock"),
        },
        DiscoveryDeclarationError::UnknownWireCode {
            domain: DiscoveryDeclarationDomain::AdmittedPeerPolicy,
            wire_code: 0_u8,
        },
        DiscoveryDeclarationError::CandidateLimitOutOfBounds {
            actual_limit: 0,
            min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        },
        DiscoveryDeclarationError::MissingOverlayRelaySupportOnSeederMap,
        DiscoveryDeclarationError::AggregatedCandidateCountExceedsMaximum {
            actual_count: 1_281,
            max_count: MAX_AGGREGATED_CANDIDATE_PEERS,
        },
    ];

    // Assert
    assert_eq!(
        DiscoveryCandidatePeerSet::try_new(oversized_params),
        Err(
            DiscoveryDeclarationError::AggregatedCandidateCountExceedsMaximum {
                actual_count: 1_281,
                max_count: MAX_AGGREGATED_CANDIDATE_PEERS,
            }
        )
    );
    assert_eq!(
        DiscoveryCandidatePeerSet::try_new(mismatch_params),
        Err(DiscoveryDeclarationError::AggregatedCandidateFormMismatch {
            expected_form: expected_peer_form,
            actual_form: unfiltered_form,
        })
    );
    assert_eq!(empty_set.output_form(), output_form);
    assert!(empty_set.contributing_sources().is_empty());
    assert!(empty_set.candidates().is_empty());
    assert_eq!(max_set.output_form(), output_form);
    assert_eq!(max_set.contributing_sources(), &sources);
    assert_eq!(max_set.candidates(), max_candidates.as_slice());
    for err in &sample_errors {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
} // discovery_candidate_peer_set_enforces_aggregated_ceiling_and_admitted_form_parity

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BRANCH-BOUNDARY-VALUES-INFALLIBLE-CONSTRUCTORS
/// Contract: DiscoveryLocatorQuery::from_single_locator, DiscoveryMemberCandidateBatch::empty, DiscoveryMemberCandidateBatch::from_single_candidate, and DiscoveryCandidatePeerSet::empty derive exact descriptors and construct valid boundary values with zero runtime failure.
/// Arrange: a MerkleStreamDeploymentSidecar SwarmLocatorProduct, a Pex LocalNetwork DiscoveryMemberOutputForm, a SeederMap LocalNetworkAdmitted Blake3Bao1k EvmAbi CandidatePeerProduct, and a LocalNetwork DiscoveryCandidatePeerSetForm.
/// Act: invoke from_single_locator, DiscoveryMemberCandidateBatch::empty, from_single_candidate, and DiscoveryCandidatePeerSet::empty via built parameter structs.
/// Assert: from_single_locator derives the exact DeploymentSidecar query form over [locator], empty batch and set hold empty slices/sources with their exact output forms, and from_single_candidate derives SeederMap LocalNetwork Blake3Bao1k EvmAbi output form over [candidate].
#[test]
fn infallible_boundary_value_constructors_derive_descriptors_and_empty_collections() {
    // Arrange
    let sidecar_swarm_form = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let sidecar_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(sidecar_swarm_form),
            view: None,
        });
    let single_query_params =
        build_single_discovery_locator_query_params(SingleDiscoveryLocatorQueryParamsOverrides {
            locator: Some(sidecar_locator.clone()),
        });

    let pex_empty_form = DiscoveryMemberOutputForm::LocalNetwork {
        source: DiscoveryIdentifier::Pex,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let empty_batch_params = build_empty_discovery_member_candidate_batch_params(
        EmptyDiscoveryMemberCandidateBatchParamsOverrides {
            output_form: Some(pex_empty_form),
        },
    );

    let seeder_peer_form = CandidatePeerForm::LocalNetworkAdmitted {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let seeder_peer =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(seeder_peer_form),
            view: None,
        });
    let single_batch_params = build_single_discovery_member_candidate_batch_params(
        SingleDiscoveryMemberCandidateBatchParamsOverrides {
            source: Some(DiscoveryIdentifier::SeederMap),
            candidate: Some(seeder_peer.clone()),
        },
    );

    let stage_empty_form = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let empty_set_params = build_empty_discovery_candidate_peer_set_params(
        EmptyDiscoveryCandidatePeerSetParamsOverrides {
            output_form: Some(stage_empty_form),
        },
    );

    // Act
    let single_query = DiscoveryLocatorQuery::from_single_locator(single_query_params);
    let empty_batch = DiscoveryMemberCandidateBatch::empty(empty_batch_params);
    let single_batch = DiscoveryMemberCandidateBatch::from_single_candidate(single_batch_params);
    let empty_set = DiscoveryCandidatePeerSet::empty(empty_set_params);

    // Assert
    assert_eq!(
        single_query.query_form(),
        DiscoveryLocatorQueryForm::from_swarm_locator_form(sidecar_swarm_form)
    );
    assert_eq!(single_query.locators(), &[sidecar_locator]);
    assert_eq!(empty_batch.source(), DiscoveryIdentifier::Pex);
    assert_eq!(empty_batch.output_form(), pex_empty_form);
    assert!(empty_batch.candidates().is_empty());
    assert_eq!(single_batch.source(), DiscoveryIdentifier::SeederMap);
    assert_eq!(
        single_batch.output_form(),
        DiscoveryMemberOutputForm::LocalNetwork {
            source: DiscoveryIdentifier::SeederMap,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        }
    );
    assert_eq!(single_batch.candidates(), &[seeder_peer]);
    assert_eq!(empty_set.output_form(), stage_empty_form);
    assert!(empty_set.contributing_sources().is_empty());
    assert!(empty_set.candidates().is_empty());
} // infallible_boundary_value_constructors_derive_descriptors_and_empty_collections
