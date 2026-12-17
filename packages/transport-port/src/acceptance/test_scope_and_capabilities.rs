//! Unit tests for `transport-port::acceptance` execution-scope, holder-scope, member-declaration capability, envelope-form, and `ObjectTarget` slot checks.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportDeclarationOverrides, TransportFinalityProfile,
    TransportHolderScopeOverrides, TransportIdentifier, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportStagePlanParamsOverrides,
    TransportTransferEnvelopeForm, build_transport_declaration, build_transport_holder_scope,
    build_transport_object_target_form, build_transport_stage_plan_params,
};

use super::{
    AcceptTransportCompositionDepsOverrides, AcceptTransportCompositionParamsOverrides,
    AcceptTransportCompositionPayloadOverrides, TransportCompositionRefusal,
    TransportObjectTargetSlotFormsOverrides, accept_transport_composition,
    build_accept_transport_composition_deps, build_accept_transport_composition_params,
    build_accept_transport_composition_payload, build_transport_object_target_slot_forms,
};

/// Covers: IC-05, BRANCH-ACCEPT-UNSUPPORTED-EXECUTION-SCOPE
/// Contract: accept_transport_composition refuses SagaRun, SagaCompensation, and SagaFinalizer execution scopes because NonIrreversible transport operations admit only StageExecution and InnerFamilyCall.
/// Arrange: table of SagaRun, SagaCompensation, and SagaFinalizer execution-scope overrides against otherwise valid default params and payload.
/// Act: invoke accept_transport_composition once per row.
/// Assert: every row returns Err(UnsupportedExecutionScope) naming Rqbit, the refused execution_scope, and NonIrreversible.
#[test]
fn accept_transport_composition_refuses_unsupported_saga_execution_scopes() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let cases = [
        (
            "BRANCH-ACCEPT-UNSUPPORTED-EXECUTION-SCOPE: saga_run",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                execution_scope: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            }),
            TransportCompositionRefusal::UnsupportedExecutionScope {
                member: TransportIdentifier::Rqbit,
                execution_scope: IdempotencyScopeKind::SagaRun,
                finality_profile: TransportFinalityProfile::NonIrreversible,
            },
        ),
        (
            "BRANCH-ACCEPT-UNSUPPORTED-EXECUTION-SCOPE: saga_compensation",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                execution_scope: Some(IdempotencyScopeKind::SagaCompensation),
                ..Default::default()
            }),
            TransportCompositionRefusal::UnsupportedExecutionScope {
                member: TransportIdentifier::Rqbit,
                execution_scope: IdempotencyScopeKind::SagaCompensation,
                finality_profile: TransportFinalityProfile::NonIrreversible,
            },
        ),
        (
            "BRANCH-ACCEPT-UNSUPPORTED-EXECUTION-SCOPE: saga_finalizer",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                execution_scope: Some(IdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            }),
            TransportCompositionRefusal::UnsupportedExecutionScope {
                member: TransportIdentifier::Rqbit,
                execution_scope: IdempotencyScopeKind::SagaFinalizer,
                finality_profile: TransportFinalityProfile::NonIrreversible,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_refusal) in cases {
        let payload = build_accept_transport_composition_payload(
            AcceptTransportCompositionPayloadOverrides::default(),
        );
        // Act
        let outcome = accept_transport_composition(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_transport_composition_refuses_unsupported_saga_execution_scopes

/// Covers: IC-05, SW-01, BRANCH-ACCEPT-HOLDER-SCOPE-OPERATION-DISALLOWED, BRANCH-ACCEPT-HOLDER-SCOPE-OBJECT-KIND-DISALLOWED, BRANCH-ACCEPT-HOLDER-SCOPE-LOCATOR-KIND-DISALLOWED, BRANCH-ACCEPT-HOLDER-SCOPE-PEER-POLICY-DISALLOWED
/// Contract: accept_transport_composition enforces least-authority TransportHolderScope operation, object-kind, locator-kind, and peer-dial-policy sets in order ahead of member capability checks.
/// Arrange: four holder-scope restriction cases respectively excluding AcquireVerifiedPieces, DeploymentCiphertext, BitTorrentV1, and LocalNetworkAdmitted.
/// Act: invoke accept_transport_composition once per restricted holder-scope case.
/// Assert: each case returns its exact HolderScopeDisallows* refusal naming Rqbit, the violated Allowed* capability field, and the disallowed plan value.
#[test]
fn accept_transport_composition_refuses_stage_plan_params_disallowed_by_holder_scope() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let cases = [
        (
            "BRANCH-ACCEPT-HOLDER-SCOPE-OPERATION-DISALLOWED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                holder_scope: Some(Some(build_transport_holder_scope(
                    TransportHolderScopeOverrides {
                        allowed_operations: Some(BTreeSet::from([
                            TransportOperationKind::TranslateRootToLocator,
                        ])),
                        allowed_peer_dial_policies: Some(BTreeSet::new()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            TransportCompositionRefusal::HolderScopeDisallowsOperation {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedOperations,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
            },
        ),
        (
            "BRANCH-ACCEPT-HOLDER-SCOPE-OBJECT-KIND-DISALLOWED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                holder_scope: Some(Some(build_transport_holder_scope(
                    TransportHolderScopeOverrides {
                        allowed_object_kinds: Some(BTreeSet::from([
                            TransportObjectKind::HeaderSidecar,
                        ])),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            TransportCompositionRefusal::HolderScopeDisallowsObjectKind {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedObjectKinds,
                object_kind: TransportObjectKind::DeploymentCiphertext,
            },
        ),
        (
            "BRANCH-ACCEPT-HOLDER-SCOPE-LOCATOR-KIND-DISALLOWED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                holder_scope: Some(Some(build_transport_holder_scope(
                    TransportHolderScopeOverrides {
                        allowed_locator_kinds: Some(BTreeSet::from([
                            SwarmLocatorKind::MerkleStreamNative,
                        ])),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            TransportCompositionRefusal::HolderScopeDisallowsLocatorKind {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedLocatorKinds,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
            },
        ),
        (
            "BRANCH-ACCEPT-HOLDER-SCOPE-PEER-POLICY-DISALLOWED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                holder_scope: Some(Some(build_transport_holder_scope(
                    TransportHolderScopeOverrides {
                        allowed_peer_dial_policies: Some(BTreeSet::from([
                            CandidatePeerPolicy::GlobalUnicastAdmitted,
                        ])),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            TransportCompositionRefusal::HolderScopeDisallowsPeerDialPolicy {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedPeerDialPolicies,
                peer_dial_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_refusal) in cases {
        let payload = build_accept_transport_composition_payload(
            AcceptTransportCompositionPayloadOverrides::default(),
        );
        // Act
        let outcome = accept_transport_composition(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_transport_composition_refuses_stage_plan_params_disallowed_by_holder_scope

/// Covers: IC-05, SW-01, BRANCH-ACCEPT-MEMBER-OBJECT-KIND-REFUSED, BRANCH-ACCEPT-MEMBER-COMMITMENT-SCHEME-REFUSED, BRANCH-ACCEPT-MEMBER-MERKLE-CODEC-REFUSED, BRANCH-ACCEPT-MEMBER-GEOMETRY-FORM-REFUSED, BRANCH-ACCEPT-MEMBER-LOCATOR-KIND-REFUSED, BRANCH-ACCEPT-MEMBER-SWARM-CODEC-REFUSED, BRANCH-ACCEPT-MEMBER-PEER-POLICY-REFUSED
/// Contract: accept_transport_composition refuses any stage plan parameter whose object kind, commitment scheme, Merkle codec, piece geometry form, locator kind, swarm codec, or peer dial policy is absent from TransportDeclaration.
/// Arrange: seven declaration capability restriction cases each omitting the default plan's selected variant from one Accepted* capability set.
/// Act: invoke accept_transport_composition once per restricted member-declaration case.
/// Assert: each case returns its exact *NotAcceptedByMember refusal naming Rqbit, the violated Accepted* capability field, and the unaccepted variant.
#[test]
fn accept_transport_composition_refuses_stage_plan_params_not_accepted_by_member_declaration() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let default_geometry = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let alternate_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let cases = [
        (
            "BRANCH-ACCEPT-MEMBER-OBJECT-KIND-REFUSED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                    accepted_object_kinds: Some(BTreeSet::from([
                        TransportObjectKind::HeaderSidecar,
                    ])),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            TransportCompositionRefusal::ObjectKindNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedObjectKinds,
                object_kind: TransportObjectKind::DeploymentCiphertext,
            },
        ),
        (
            "BRANCH-ACCEPT-MEMBER-COMMITMENT-SCHEME-REFUSED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                    accepted_commitment_schemes: Some(BTreeSet::from([
                        CommitmentSchemeId::Blake3Bao1k,
                    ])),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            TransportCompositionRefusal::CommitmentSchemeNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedCommitmentSchemes,
                commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "BRANCH-ACCEPT-MEMBER-MERKLE-CODEC-REFUSED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                    accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::EvmAbi])),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            TransportCompositionRefusal::MerkleCodecNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedMerkleCodecs,
                merkle_codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
        (
            "BRANCH-ACCEPT-MEMBER-GEOMETRY-FORM-REFUSED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                    accepted_geometry_forms: Some(BTreeSet::from([alternate_geometry])),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            TransportCompositionRefusal::PieceGeometryFormNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedGeometryForms,
                geometry_form: default_geometry,
            },
        ),
        (
            "BRANCH-ACCEPT-MEMBER-LOCATOR-KIND-REFUSED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                    accepted_locator_kinds: Some(BTreeSet::from([
                        SwarmLocatorKind::MerkleStreamNative,
                    ])),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            TransportCompositionRefusal::LocatorKindNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedLocatorKinds,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
            },
        ),
        (
            "BRANCH-ACCEPT-MEMBER-SWARM-CODEC-REFUSED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                    accepted_swarm_codecs: Some(BTreeSet::from([SwarmCodecKind::EvmAbi])),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            TransportCompositionRefusal::SwarmCodecNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedSwarmCodecs,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
            },
        ),
        (
            "BRANCH-ACCEPT-MEMBER-PEER-POLICY-REFUSED",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                    accepted_peer_dial_policies: Some(BTreeSet::from([
                        CandidatePeerPolicy::GlobalUnicastAdmitted,
                    ])),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            TransportCompositionRefusal::PeerDialPolicyNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedPeerDialPolicies,
                peer_dial_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_refusal) in cases {
        let payload = build_accept_transport_composition_payload(
            AcceptTransportCompositionPayloadOverrides::default(),
        );
        // Act
        let outcome = accept_transport_composition(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_transport_composition_refuses_stage_plan_params_not_accepted_by_member_declaration

/// Covers: IC-05, SW-01, BRANCH-ACCEPT-ENVELOPE-FORM-MISMATCH, BRANCH-ACCEPT-OBJECT-TARGET-FORM-MISMATCH, BRANCH-ACCEPT-TARGET-IDENTITY-FORM-MISMATCH, BRANCH-ACCEPT-TARGET-ROOT-OR-GEOMETRY-FORM-MISMATCH
/// Contract: accept_transport_composition refuses incoming envelope forms or ObjectTarget constituent descriptors that disagree with stage_plan_params, including omitted or extraneous DeploymentId and ParameterSetDigest forms, non-matching or Plaintext MerkleRoot forms, and mismatched PieceGeometry forms.
/// Arrange: table of mismatched envelope_form, composite target_form, deployment_id_form (on DeploymentCiphertext and RootScopedCiphertext), parameter_set_digest_form (on DeploymentCiphertext and HeaderSidecar), PlaintextPublic object_root_form, and piece_geometry_form payloads.
/// Act: invoke accept_transport_composition once per mismatch case.
/// Assert: each case returns its exact EnvelopeFormMismatch, ObjectTargetFormMismatch, TargetDeploymentIdFormMismatch, TargetParameterSetDigestFormMismatch, TargetMerkleRootFormMismatch, or TargetPieceGeometryFormMismatch refusal.
#[test]
fn accept_transport_composition_refuses_envelope_and_object_target_form_mismatches() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let default_target = build_transport_object_target_form(Default::default());
    let sidecar_target = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let root_only_target = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::RootScopedCiphertext),
        ..Default::default()
    });
    let expected_envelope = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: default_target,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
    };
    let mismatched_envelope = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: default_target,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mismatched_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let plaintext_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let sidecar_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(sidecar_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
    });
    let root_only_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(root_only_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
    });
    let cases = [
        (
            "BRANCH-ACCEPT-ENVELOPE-FORM-MISMATCH",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(mismatched_envelope),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::EnvelopeFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_form: expected_envelope,
                actual_form: mismatched_envelope,
            },
        ),
        (
            "BRANCH-ACCEPT-OBJECT-TARGET-FORM-MISMATCH",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            target_form: Some(sidecar_target),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::ObjectTargetFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_form: default_target,
                actual_form: sidecar_target,
            },
        ),
        (
            "BRANCH-ACCEPT-TARGET-IDENTITY-FORM-MISMATCH: missing deployment_id on DeploymentCiphertext",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            deployment_id_form: Some(None),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetDeploymentIdFormMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::DeploymentCiphertext,
                expected_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                actual_form: None,
            },
        ),
        (
            "BRANCH-ACCEPT-TARGET-IDENTITY-FORM-MISMATCH: extraneous deployment_id on RootScopedCiphertext",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(root_only_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(root_only_plan.expected_input_form()),
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            target_form: Some(root_only_target),
                            deployment_id_form: Some(Some(
                                DeploymentIdFormDescriptor::CanonicalBytes64,
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetDeploymentIdFormMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::RootScopedCiphertext,
                expected_form: None,
                actual_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            },
        ),
        (
            "BRANCH-ACCEPT-TARGET-IDENTITY-FORM-MISMATCH: extraneous parameter_set_digest on DeploymentCiphertext",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            parameter_set_digest_form: Some(Some(
                                ParameterSetDigestFormDescriptor::CanonicalBytes64,
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetParameterSetDigestFormMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::DeploymentCiphertext,
                expected_form: None,
                actual_form: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
            },
        ),
        (
            "BRANCH-ACCEPT-TARGET-IDENTITY-FORM-MISMATCH: missing parameter_set_digest on HeaderSidecar",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(sidecar_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(sidecar_plan.expected_input_form()),
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            target_form: Some(sidecar_target),
                            parameter_set_digest_form: Some(None),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetParameterSetDigestFormMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::HeaderSidecar,
                expected_form: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
                actual_form: None,
            },
        ),
        (
            "BRANCH-ACCEPT-TARGET-ROOT-OR-GEOMETRY-FORM-MISMATCH: plaintext MerkleRootForm forbidden",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            object_root_form: Some(plaintext_root_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetMerkleRootFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_role: MerkleObjectRole::Ciphertext,
                expected_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                actual_form: plaintext_root_form,
            },
        ),
        (
            "BRANCH-ACCEPT-TARGET-ROOT-OR-GEOMETRY-FORM-MISMATCH: geometry form mismatch",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            piece_geometry_form: Some(mismatched_geometry),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetPieceGeometryFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_form: default_target.geometry_form,
                actual_form: mismatched_geometry,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_transport_composition(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_transport_composition_refuses_envelope_and_object_target_form_mismatches
