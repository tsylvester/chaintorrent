//! Unit tests for pre-decode query-receipt acceptance branches in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope,
};

use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, build_discovery_declaration,
};

use super::{
    AcceptDiscoveryDepsOverrides, AcceptDiscoveryParamsOverrides, AcceptDiscoveryPayloadOverrides,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryCompositionRefusal,
    DiscoveryQueryReceiptDescriptorsOverrides, DiscoveryReceivedEnvelopeForms, accept_discovery,
    build_accept_discovery_deps, build_accept_discovery_params, build_accept_discovery_payload,
    build_discovery_query_receipt_descriptors,
};

/// Covers: IC-05, SW-02, BRANCH-QUERY-RECEIPT-INVALID-IDEMPOTENCY-SCOPE
/// Contract: in DiscoveryAcceptanceMode::QueryReceipt, accept_discovery refuses SagaRun, SagaCompensation, and SagaFinalizer idempotency scopes prior to decoding.
/// Arrange: default admitted stage parameters evaluated across all three forbidden IdempotencyScopeKind variants.
/// Act: invoke accept_discovery in QueryReceipt mode for each forbidden scope row.
/// Assert: each row returns Err(DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope { actual_scope }).
#[test]
fn accept_discovery_refuses_forbidden_idempotency_scopes_on_query_receipt() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let cases = [
        ("saga_run", IdempotencyScopeKind::SagaRun),
        ("saga_compensation", IdempotencyScopeKind::SagaCompensation),
        ("saga_finalizer", IdempotencyScopeKind::SagaFinalizer),
    ];

    for (case_name, forbidden_scope) in cases {
        let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default());
        let query_receipt =
            build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
                idempotency_scope: Some(forbidden_scope),
                ..DiscoveryQueryReceiptDescriptorsOverrides::default()
            });
        let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
            mode: Some(DiscoveryAcceptanceMode::QueryReceipt(query_receipt)),
            ..AcceptDiscoveryPayloadOverrides::default()
        });

        // Act
        let outcome = accept_discovery(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope {
                    actual_scope: forbidden_scope,
                }
            ),
            "case {case_name} must fail closed on invalid idempotency scope"
        );
    }
} // accept_discovery_refuses_forbidden_idempotency_scopes_on_query_receipt

/// Covers: IC-05, SW-02, BRANCH-QUERY-RECEIPT-UNSUPPORTED-RESUME-BY-KEY
/// Contract: in QueryReceipt mode with an admitted idempotency scope, accept_discovery refuses DiscoveryReceivedEnvelopeForms::ResumeByKey on a ReadOnlyNonIrreversible family.
/// Arrange: default admitted stage parameters with InnerFamilyCall scope and envelope_forms set to ResumeByKey.
/// Act: invoke accept_discovery in QueryReceipt mode with ResumeByKey.
/// Assert: returns Err(UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture: ReadOnlyNonIrreversible }).
#[test]
fn accept_discovery_refuses_resume_by_key_on_read_only_discovery_family() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default());
    let query_receipt =
        build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
            idempotency_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
            envelope_forms: Some(DiscoveryReceivedEnvelopeForms::ResumeByKey),
        });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        mode: Some(DiscoveryAcceptanceMode::QueryReceipt(query_receipt)),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily {
                effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
            }
        )
    );
} // accept_discovery_refuses_resume_by_key_on_read_only_discovery_family

/// Covers: IC-05, BS20, BRANCH-QUERY-RECEIPT-DECLARED-FORM-MISMATCH
/// Contract: in QueryReceipt mode with a Fresh envelope, accept_discovery refuses when envelope declared_query_form disagrees with payload.query_form.
/// Arrange: payload.query_form set to DeploymentCiphertext BitTorrentV1 FieldFrame while envelope declared_query_form carries EvmAbi.
/// Act: invoke accept_discovery in QueryReceipt mode with mismatched declared_query_form.
/// Assert: returns Err(ReceiptQueryFormMismatch { expected_query_form, received_query_form }).
#[test]
fn accept_discovery_refuses_query_receipt_declared_form_mismatch() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let expected_query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let received_query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default());
    let query_receipt =
        build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
            envelope_forms: Some(DiscoveryReceivedEnvelopeForms::Fresh {
                declared_query_form: received_query_form,
                received_locator_forms: vec![expected_query_form.swarm_locator_form()],
            }),
            ..DiscoveryQueryReceiptDescriptorsOverrides::default()
        });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(expected_query_form),
        mode: Some(DiscoveryAcceptanceMode::QueryReceipt(query_receipt)),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::ReceiptQueryFormMismatch {
            expected_query_form,
            received_query_form,
        })
    );
} // accept_discovery_refuses_query_receipt_declared_form_mismatch

/// Covers: IC-05, BS20, BRANCH-QUERY-RECEIPT-LOCATOR-COUNT-OUT-OF-BOUNDS
/// Contract: accept_discovery refuses query receipts whose received_locator_forms count is empty (0) or exceeds MAX_DISCOVERY_LOCATORS_PER_QUERY (16) prior to decode.
/// Arrange: two QueryReceipt cases with matching declared_query_form: one empty (0 locators) and one over-ceiling (17 locators).
/// Act: invoke accept_discovery on both boundary-violating locator counts.
/// Assert: both cases return Err(ReceiptLocatorCountOutOfBounds { actual_count, min_count: 1, max_count: 16 }).
#[test]
fn accept_discovery_refuses_query_receipt_locator_count_out_of_bounds() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let primary_form = query_form.swarm_locator_form();
    let cases = [
        ("empty_zero_locators", Vec::new(), 0_usize),
        (
            "over_max_seventeen_locators",
            vec![primary_form; 17],
            17_usize,
        ),
    ];

    for (case_name, locators, expected_actual_count) in cases {
        let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default());
        let query_receipt =
            build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
                envelope_forms: Some(DiscoveryReceivedEnvelopeForms::Fresh {
                    declared_query_form: query_form,
                    received_locator_forms: locators,
                }),
                ..DiscoveryQueryReceiptDescriptorsOverrides::default()
            });
        let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
            query_form: Some(query_form),
            mode: Some(DiscoveryAcceptanceMode::QueryReceipt(query_receipt)),
        });

        // Act
        let outcome = accept_discovery(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
                    actual_count: expected_actual_count,
                    min_count: 1,
                    max_count: 16,
                }
            ),
            "case {case_name} must fail closed on out-of-bounds locator count"
        );
    }
} // accept_discovery_refuses_query_receipt_locator_count_out_of_bounds

/// Covers: IC-05, BS20, BRANCH-QUERY-RECEIPT-PRIMARY-LOCATOR-MISMATCH
/// Contract: when locator count lies within 1..=16, accept_discovery refuses when received_locator_forms[0] differs from payload.query_form.swarm_locator_form().
/// Arrange: Fresh query receipt whose primary [0] descriptor is MerkleStreamDeploymentCiphertext EvmAbi while [1] matches the BitTorrentV1DeploymentCiphertext FieldFrame query form.
/// Act: invoke accept_discovery on the primary-mismatched Fresh query receipt.
/// Assert: returns Err(ReceiptPrimaryLocatorFormMismatch { expected_locator_form, actual_locator_form }).
#[test]
fn accept_discovery_refuses_query_receipt_primary_locator_form_mismatch() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let expected_locator_form = query_form.swarm_locator_form();
    let actual_locator_form = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default());
    let query_receipt =
        build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
            envelope_forms: Some(DiscoveryReceivedEnvelopeForms::Fresh {
                declared_query_form: query_form,
                received_locator_forms: vec![actual_locator_form, expected_locator_form],
            }),
            ..DiscoveryQueryReceiptDescriptorsOverrides::default()
        });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        mode: Some(DiscoveryAcceptanceMode::QueryReceipt(query_receipt)),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch {
                expected_locator_form,
                actual_locator_form,
            }
        )
    );
} // accept_discovery_refuses_query_receipt_primary_locator_form_mismatch

/// Covers: IC-05, BS20, BRANCH-QUERY-RECEIPT-SECONDARY-SCOPE-OR-SCHEME-MISMATCH
/// Contract: when received_locator_forms[0] matches, accept_discovery scans secondary multi-homed locators in priority order and refuses the initial descriptor disagreeing in SwarmLocatorScope or CommitmentSchemeId.
/// Arrange: two multi-homed Fresh query receipts whose [0] matches and [1] is a valid EvmAbi secondary, followed in case 1 by a RootOnly scope mismatch ahead of a scheme mismatch, and in case 2 by a Blake3Bao1k scheme mismatch sharing DeploymentCiphertext scope.
/// Act: invoke accept_discovery on both secondary-mismatch cases.
/// Assert: each case fails closed on the initial offending secondary descriptor with Err(ReceiptSecondaryLocatorScopeOrSchemeMismatch { expected_scope, expected_scheme_id, offending_locator_form }).
#[test]
fn accept_discovery_refuses_initial_secondary_locator_disagreeing_in_scope_or_scheme() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let primary_form = query_form.swarm_locator_form();
    let valid_secondary = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let scope_offender = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let scheme_offender = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let cases = [
        (
            "scope_mismatch_before_scheme_mismatch",
            vec![
                primary_form,
                valid_secondary,
                scope_offender,
                scheme_offender,
            ],
            scope_offender,
        ),
        (
            "scheme_mismatch_with_matching_scope",
            vec![primary_form, valid_secondary, scheme_offender],
            scheme_offender,
        ),
    ];

    for (case_name, locators, expected_offender) in cases {
        let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides::default());
        let query_receipt =
            build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
                envelope_forms: Some(DiscoveryReceivedEnvelopeForms::Fresh {
                    declared_query_form: query_form,
                    received_locator_forms: locators,
                }),
                ..DiscoveryQueryReceiptDescriptorsOverrides::default()
            });
        let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
            query_form: Some(query_form),
            mode: Some(DiscoveryAcceptanceMode::QueryReceipt(query_receipt)),
        });

        // Act
        let outcome = accept_discovery(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
                    expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                    expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    offending_locator_form: expected_offender,
                }
            ),
            "case {case_name} must fail closed on the initial offending secondary locator"
        );
    }
} // accept_discovery_refuses_initial_secondary_locator_disagreeing_in_scope_or_scheme

/// Covers: IC-05, SW-02, BS16, BS20, BRANCH-ACCEPT-QUERY-RECEIPT
/// Contract: accept_discovery admits a runtime QueryReceipt with StageExecution or InnerFamilyCall scope, Fresh multi-homed locators (1..=16) sharing scope and scheme, and seeder_map_chain_service == None even when evaluating SeederMap.
/// Arrange: SingleMember SeederMap (limit 96) with seeder_map_chain_service set to None, InnerFamilyCall scope, and 16 multi-homed DeploymentCiphertext locators across BitTorrentV1 and MerkleStreamNative.
/// Act: invoke accept_discovery in DiscoveryAcceptanceMode::QueryReceipt.
/// Assert: returns Ok(DiscoveryAcceptedForms) with SeederMap member output form and effective limit 96.
#[test]
fn accept_discovery_admits_multi_homed_query_receipt_without_chain_service_forms() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        max_candidates_per_query: Some(96),
        ..DiscoveryDeclarationOverrides::default()
    });
    let mut locators = vec![query_form.swarm_locator_form(); 15];
    locators.push(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(seeder_decl)),
        seeder_map_chain_service: Some(None),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let query_receipt =
        build_discovery_query_receipt_descriptors(DiscoveryQueryReceiptDescriptorsOverrides {
            idempotency_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
            envelope_forms: Some(DiscoveryReceivedEnvelopeForms::Fresh {
                declared_query_form: query_form,
                received_locator_forms: locators,
            }),
        });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        mode: Some(DiscoveryAcceptanceMode::QueryReceipt(query_receipt)),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert!(outcome.is_ok());
    if let Ok(accepted) = outcome {
        assert_eq!(
            accepted
                .member_output_forms
                .get(&DiscoveryIdentifier::SeederMap),
            Some(&DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::SeederMap,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            })
        );
        assert_eq!(
            accepted
                .effective_member_candidate_limits
                .get(&DiscoveryIdentifier::SeederMap),
            Some(&96_usize)
        );
    }
} // accept_discovery_admits_multi_homed_query_receipt_without_chain_service_forms
