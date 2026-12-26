//! Unit tests for `call_cas` slot-form, root, provenance, ticket-admission, and `Fresh`/`ResumeByKey` pin-form `accept_cas_forms` refusals.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm,
    MerkleOutboardProductConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_merkle_outboard_product,
    build_merkle_root_product, build_merkle_verified_slice_product,
};

use crate::declaration::{
    CasCommitProvenanceKind, CasFinalityMode, CasIdentifier, CasInputSlotName,
    CasMemberDeclarationConstructorParamsOverrides, CasOperationKind, CasPinFormDescriptor,
    CasRootFormDescriptor, CasStagePlanParamsOverrides, build_cas_member_declaration,
    build_cas_stage_plan_params,
};
use crate::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use crate::port::{
    CasCallPayload, CasCallPayloadOverrides, CasCallReturn, CasCommitArtifactInputOverrides,
    CasCommitProvenanceInput, CasInputOverrides, CasInvocationEnvelope, CasOperationInput,
    CasPinProjectInputOverrides, CasUnpinProjectInputOverrides, build_cas_call_payload,
    build_cas_commit_artifact_input, build_cas_input, build_cas_pin_project_input,
    build_cas_unpin_project_input,
};

use super::call_cas;
use super::interface::CasCallParams;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, CasRegisteredMemberOverrides,
    build_cas_call_deps, build_cas_call_params, build_cas_registered_member,
};
use super::mock_fixtures::block_on_future;
use super::test_harness::{InMemoryTestPort, PortFaultMode, SharedTestPort};

struct SlotRefusalCase {
    name: &'static str,
    params: CasCallParams,
    payload: CasCallPayload,
    expected_error: CasError,
    expected_ticket: Option<SingleUseWrapper>,
}

struct SlotRefusalOutcome {
    name: &'static str,
    outcome: CasCallReturn,
    expected_error: CasError,
    expected_ticket: Option<SingleUseWrapper>,
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CALL-ACCEPTANCE-REFUSED@v3
/// Contract: call_cas maps non-PlaintextPublic root, unaccepted root/outboard/slice codecs, unaccepted provenance, disallowed public ticket, and Fresh/ResumeByKey unaccepted pin forms onto exact CasRefusalDetail variants with zero port dispatch.
/// Arrange: constrained Filesystem member (FieldFrame-only, UpstreamOnly, Unpinned-only, admits_public_single_use_input = false) and offending Fresh and ResumeByKey payloads built directly from builders.
/// Act: invoke call_cas over each offending slot-form payload.
/// Assert: port receives zero invocations and every outcome equals the exact whole expected ValueRefusal CasError with exact moved single-use ticket recovery.
#[test]
fn call_cas_maps_slot_form_root_provenance_and_resume_pin_refusals() {
    // Arrange
    let SharedTestPort { spy, port } = InMemoryTestPort::shared(PortFaultMode::Normal);
    let deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                port,
                CasRegisteredMemberOverrides {
                    declaration: Some(build_cas_member_declaration(
                        CasMemberDeclarationConstructorParamsOverrides {
                            accepted_root_forms: Some(BTreeSet::from([
                                CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                                    codec_kind: MerkleCodecKind::FieldFrame,
                                },
                            ])),
                            accepted_pin_forms: Some(BTreeSet::from([
                                CasPinFormDescriptor::Unpinned,
                            ])),
                            accepted_commit_provenance_kinds: Some(BTreeSet::from([
                                CasCommitProvenanceKind::PublicUpstreamIngest,
                            ])),
                            accepted_deployment_id_forms: Some(BTreeSet::new()),
                            admits_public_single_use_input: Some(false),
                            ..Default::default()
                        },
                    )),
                },
            ),
        )])),
    });
    let ciphertext_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let commit_call_params = build_cas_call_params(Default::default());
    let pin_call_params = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::PinProject),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let unpin_call_params = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::UnpinProject),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });

    let slot_cases: Vec<SlotRefusalCase> = vec![
        SlotRefusalCase {
            name: "non_plaintext_public_root_rejected",
            params: commit_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CommitArtifact(
                            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                                target_root: Some(build_merkle_root_product(
                                    MerkleRootProductConstructorParamsOverrides {
                                        form: Some(ciphertext_root_form),
                                        view: None,
                                    },
                                )),
                                ..Default::default()
                            }),
                        )),
                        single_use_ticket: Some(None),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected {
                    actual_form: ciphertext_root_form,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "disallowed_public_single_use_ticket",
            params: commit_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CommitArtifact(
                            build_cas_commit_artifact_input(Default::default()),
                        )),
                        single_use_ticket: Some(Some(build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                material: Some(SingleUseMaterial::Public(
                                    b"NO_TICKET_MEMBER".to_vec(),
                                )),
                                ..Default::default()
                            },
                        ))),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::SingleUseTicket,
                },
                unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"NO_TICKET_MEMBER".to_vec())),
                        ..Default::default()
                    },
                )),
            }),
            expected_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"NO_TICKET_MEMBER".to_vec())),
                    ..Default::default()
                },
            )),
        },
        SlotRefusalCase {
            name: "unaccepted_root_codec",
            params: commit_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CommitArtifact(
                            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                                target_root: Some(build_merkle_root_product(
                                    MerkleRootProductConstructorParamsOverrides {
                                        form: Some(MerkleRootForm::PlaintextPublic {
                                            codec_kind: MerkleCodecKind::EvmAbi,
                                        }),
                                        view: None,
                                    },
                                )),
                                ..Default::default()
                            }),
                        )),
                        single_use_ticket: Some(None),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TargetRoot,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "mismatched_outboard_codec",
            params: commit_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CommitArtifact(
                            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                                tarball_outboard: Some(build_merkle_outboard_product(
                                    MerkleOutboardProductConstructorParamsOverrides {
                                        form: Some(MerkleOutboardForm::PlaintextPublic {
                                            codec_kind: MerkleCodecKind::EvmAbi,
                                        }),
                                        view: None,
                                    },
                                )),
                                ..Default::default()
                            }),
                        )),
                        single_use_ticket: Some(None),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TarballOutboard,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "mismatched_verified_slice_codec",
            params: commit_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CommitArtifact(
                            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                                tarball_slices: Some(vec![build_merkle_verified_slice_product(
                                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                                        form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                                            codec_kind: MerkleCodecKind::EvmAbi,
                                        }),
                                        view: None,
                                    },
                                )]),
                                ..Default::default()
                            }),
                        )),
                        single_use_ticket: Some(None),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TarballVerifiedSlice,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "unaccepted_commit_provenance_kind",
            params: commit_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CommitArtifact(
                            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                                commit_provenance: Some(
                                    CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                                        deployment_id:
                                            protocol_products::deployment_identity::build_deployment_id(
                                                Default::default(),
                                            ),
                                        reauthorizable_after_eviction: false,
                                    },
                                ),
                                ..Default::default()
                            }),
                        )),
                        single_use_ticket: Some(None),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::CommitProvenance,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "fresh_pin_project_unaccepted_pin_form",
            params: pin_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::PinProject(
                            build_cas_pin_project_input(CasPinProjectInputOverrides::default()),
                        )),
                        single_use_ticket: Some(None),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::PinProject,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::ProjectPin,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "fresh_unpin_project_unaccepted_pin_form",
            params: unpin_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::UnpinProject(
                            build_cas_unpin_project_input(CasUnpinProjectInputOverrides::default()),
                        )),
                        single_use_ticket: Some(None),
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::UnpinProject,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::ProjectPin,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "resume_pin_project_unaccepted_pin_form",
            params: pin_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::PinProject,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::ProjectPin,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        SlotRefusalCase {
            name: "resume_unpin_project_unaccepted_pin_form",
            params: unpin_call_params,
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::UnpinProject,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::ProjectPin,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
    ];

    // Act
    let mut slot_outcomes = Vec::with_capacity(slot_cases.len());
    for case in slot_cases {
        let outcome = block_on_future(call_cas(&deps, case.params, case.payload));
        slot_outcomes.push(SlotRefusalOutcome {
            name: case.name,
            outcome,
            expected_error: case.expected_error,
            expected_ticket: case.expected_ticket,
        });
    }

    // Assert
    assert_eq!(spy.invocation_count(), 0);
    for recorded in slot_outcomes {
        let case_name = recorded.name;
        let err = recorded.outcome.expect_err(case_name);
        assert_eq!(err, recorded.expected_error, "case: {case_name}");
        assert_eq!(
            err.into_unconsumed_single_use_ticket(),
            recorded.expected_ticket,
            "case ticket: {case_name}"
        );
    }
} // call_cas_maps_slot_form_root_provenance_and_resume_pin_refusals
