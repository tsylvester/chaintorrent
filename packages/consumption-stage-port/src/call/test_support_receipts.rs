//! Receipt-decoding helpers and decrypt-output builder for [`super::test_support_port::ReferenceConsumptionStagePort`].

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use protocol_products::capsule_and_key_forms::{
    SidecarEntryProductReceiptParams, SingleUseEncapsulatedKeyProductReceiptParams,
    SingleUsePieceGroupKeyProductReceiptParams,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, DeploymentHashCardReceiptParams,
    ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::credential_forms::ParameterSetProductReceiptParams;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, DeploymentIdView, EntitlementIdReceiptParams,
    IntervalIndexReceiptParams, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
    PrincipalIdReceiptParams, build_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopeSecretKeyProductReceiptParams,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentReceiptParams;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams,
    DecodeMerkleOutboardParams, DecodeMerkleRootParams, DecodeMerkleVerificationSecretParams,
    DecodeMerkleVerifiedSliceParams, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    PlaintextRootDisclosureMode, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};
use protocol_products::piece_geometry::{
    DecodeGroupIndexReceiptParams, DecodePieceGeometryReceiptParams, GroupIndex,
    GroupIndexConstructorParams,
};
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::declaration::{
    AttemptContext, ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot,
    ConsumptionStagePlanParams, DecryptedPieceGroupOutput, DecryptedPlaintextOutput,
    DecryptedPlaintextOutputForm, UnverifiedAbsentPlaintextSlice,
    UnverifiedAbsentPlaintextSliceConstructorParams, UnwrapAndDecryptGroupInput,
};

use super::interface_contract::ConsumptionStageConformanceDefect;
use super::test_support_port::PortFaultMode;

pub(super) fn decode_attempt_context_receipts(
    context: &AttemptContext,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionInputSlot> {
    let auth = plan_params.authorization_form();
    context
        .deployment_id()
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    context
        .parameter_set_digest()
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    context
        .entitlement_contract()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: auth.principal_form(),
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    context
        .holder_identity()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: auth.principal_form(),
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    context
        .entitlement_id()
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: auth.entitlement_form(),
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    context
        .bound_handshake_key()
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: auth.handshake_key_form(),
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    context
        .device_key_commitment()
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: auth.device_key_form(),
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    context
        .interval_index()
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: auth.interval_form(),
        })
        .map_err(|_| ConsumptionInputSlot::AttemptContext)?;
    Ok(())
}

pub(super) fn decode_unwrap_receipts(
    input: &UnwrapAndDecryptGroupInput,
    plan_params: &ConsumptionStagePlanParams,
    skip_pairwise_check: bool,
) -> Result<(), ConsumptionInputSlot> {
    decode_attempt_context_receipts(&input.attempt_context, plan_params)?;
    let pre = plan_params.pre_decapsulation_form();
    let acq = plan_params.acquisition_form();
    let dec = plan_params.decrypt_form();

    input
        .release_compatibility_set
        .decode_receipt(ReleaseCompatibilitySetReceiptParams {
            accepted_form: pre.release_set_form(),
        })
        .map_err(|_| ConsumptionInputSlot::ReleaseCompatibilitySet)?;
    input
        .compatibility_statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: pre.statement_form(),
        })
        .map_err(|_| ConsumptionInputSlot::CompatibilityStatement)?;
    input
        .hash_card
        .decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: pre.hash_card_form(),
            admitted_release_set: None,
        })
        .map_err(|_| ConsumptionInputSlot::HashCard)?;
    input
        .piece_geometry
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: pre.piece_geometry_form(),
        })
        .map_err(|_| ConsumptionInputSlot::PieceGeometry)?;
    input
        .group_index
        .decode_receipt(DecodeGroupIndexReceiptParams {
            accepted_form: pre.group_index_form(),
        })
        .map_err(|_| ConsumptionInputSlot::GroupIndex)?;
    input
        .ciphertext_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: acq.ciphertext_slice_form(),
        })
        .map_err(|_| ConsumptionInputSlot::CiphertextSlice)?;
    input
        .sidecar_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: acq.sidecar_slice_form(),
        })
        .map_err(|_| ConsumptionInputSlot::SidecarSlice)?;
    input
        .plaintext_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: acq.plaintext_root_form(),
        })
        .map_err(|_| ConsumptionInputSlot::MerkleRoot)?;
    if let (Some(outboard), Some(expected_form)) =
        (&input.plaintext_outboard, acq.plaintext_outboard_form())
    {
        outboard
            .decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: expected_form,
            })
            .map_err(|_| ConsumptionInputSlot::PlaintextOutboard)?;
    }
    if let (Some(secret), Some(expected_form)) =
        (&input.verification_secret, acq.verification_secret_form())
    {
        secret
            .decode_receipt(DecodeMerkleVerificationSecretParams {
                accepted_form: expected_form,
            })
            .map_err(|_| ConsumptionInputSlot::VerificationSecret)?;
    }
    input
        .ciphertext_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: acq.ciphertext_locator_form(),
        })
        .map_err(|_| ConsumptionInputSlot::SwarmLocator)?;
    input
        .sidecar_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: acq.sidecar_locator_form(),
        })
        .map_err(|_| ConsumptionInputSlot::SwarmLocator)?;
    input
        .parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: dec.parameter_set_form(),
        })
        .map_err(|_| ConsumptionInputSlot::ParameterSet)?;
    let is_pairwise_envelope = input
        .envelope
        .form_descriptor()
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra();
    if !(skip_pairwise_check && is_pairwise_envelope) {
        input
            .envelope
            .decode_receipt(EnvelopeProductReceiptParams {
                accepted_form: dec.envelope_form(),
            })
            .map_err(|_| ConsumptionInputSlot::Envelope)?;
    }
    let is_pairwise_sk = input
        .envelope_secret_key
        .form_descriptor()
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra();
    if !(skip_pairwise_check && is_pairwise_sk) {
        input
            .envelope_secret_key
            .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                accepted_form: dec.envelope_secret_key_form(),
            })
            .map_err(|_| ConsumptionInputSlot::EnvelopeSecretKey)?;
    }
    input
        .sidecar_entry
        .decode_receipt(SidecarEntryProductReceiptParams {
            accepted_form: pre.sidecar_entry_form(),
        })
        .map_err(|_| ConsumptionInputSlot::SidecarEntry)?;
    for item in &input.single_use_decrypt_inputs {
        match item {
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(product) => {
                product
                    .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                        accepted_form: dec.encapsulated_key_form(),
                    })
                    .map_err(|_| ConsumptionInputSlot::SingleUseDecryptInput)?;
            }
            ConsumptionDecryptSingleUseInputs::PieceGroupKey(product) => {
                product
                    .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                        accepted_form: dec.piece_group_key_form(),
                    })
                    .map_err(|_| ConsumptionInputSlot::SingleUseDecryptInput)?;
            }
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(_) => {}
        }
    }
    Ok(())
}

pub(super) fn build_conforming_decrypt_output(
    input: &UnwrapAndDecryptGroupInput,
    plan_params: &ConsumptionStagePlanParams,
    fault: &PortFaultMode,
) -> DecryptedPieceGroupOutput {
    let mut deployment_id = input.attempt_context.deployment_id().clone();
    let mut group_index = input.attempt_context.group_index();
    let mut decrypted_piece_range_count = input.piece_range_count;
    let output_form = plan_params
        .acquisition_form()
        .emitted_plaintext_output_form();

    let mut plaintext = match output_form {
        DecryptedPlaintextOutputForm::VerifiedPublic { codec_kind } => {
            let root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
                bytes: input.attempt_context.asset_root().to_bytes(),
            })
            .expect("Public mode asset_root is CtMerkle512");
            let slice_form = MerkleVerifiedSliceForm::PlaintextPublic { codec_kind };
            let slice_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Public)),
                root: Some(root.into_merkle_root()),
                ..Default::default()
            });
            DecryptedPlaintextOutput::VerifiedPublic {
                plaintext_root: root,
                plaintext_slice: build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(slice_form),
                        view: Some(slice_view),
                    },
                ),
            }
        }
        DecryptedPlaintextOutputForm::VerifiedKeyed {
            scheme_id,
            codec_kind,
        } => {
            let root = input.attempt_context.asset_root();
            let slice_form = MerkleVerifiedSliceForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            };
            let slice_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
                scheme_id: Some(scheme_id),
                disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Keyed)),
                root: Some(root),
                ..Default::default()
            });
            DecryptedPlaintextOutput::VerifiedKeyed {
                plaintext_root: root,
                plaintext_slice: build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(slice_form),
                        view: Some(slice_view),
                    },
                ),
            }
        }
        DecryptedPlaintextOutputForm::UnverifiedAbsent => {
            let bytes = match fault {
                PortFaultMode::LeakSecretInAbsentPlaintextOutput => input
                    .single_use_decrypt_inputs
                    .first()
                    .and_then(|item| match item {
                        ConsumptionDecryptSingleUseInputs::PieceGroupKey(p) => p
                            .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                                accepted_form: p.form_descriptor(),
                            })
                            .ok()
                            .map(|v| v.key_material.expose_secret_bytes().to_vec()),
                        ConsumptionDecryptSingleUseInputs::EncapsulatedKey(p) => p
                            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                                accepted_form: p.form_descriptor(),
                            })
                            .ok()
                            .map(|v| v.key_material.expose_secret_bytes().to_vec()),
                        ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(_) => None,
                    })
                    .unwrap_or_else(|| vec![0x42_u8; 32]),
                PortFaultMode::None
                | PortFaultMode::YieldOnceBeforeReady
                | PortFaultMode::ReturnWrongOperationOutput
                | PortFaultMode::ReturnWrongIntervalOutputWithOverflowSingleUse
                | PortFaultMode::ReturnOpaqueMemberError
                | PortFaultMode::ReturnPendingSettlementRetryExhausted
                | PortFaultMode::InjectConformanceDefect(_)
                | PortFaultMode::FailAcceptedCaseWithRefusal
                | PortFaultMode::AcceptMalformedEncoding
                | PortFaultMode::MalformedEncodingWrongDisposition
                | PortFaultMode::DropRecoveredSingleUseOnRefusal
                | PortFaultMode::MutateRecoveredSingleUseOnRefusal
                | PortFaultMode::AcceptPairwiseEnvelope
                | PortFaultMode::LeakSecretInErrorDisplay => vec![0x42_u8; 16],
            };
            let total = u64::try_from(bytes.len()).expect("len fits u64");
            DecryptedPlaintextOutput::UnverifiedAbsent {
                plaintext_slice: UnverifiedAbsentPlaintextSlice::try_new(
                    UnverifiedAbsentPlaintextSliceConstructorParams {
                        total_byte_length: total,
                        slice_start: 0,
                        plaintext_bytes: bytes,
                    },
                )
                .expect("valid absent plaintext slice"),
            }
        }
    };

    if let PortFaultMode::InjectConformanceDefect(defect) = fault {
        match defect {
            ConsumptionStageConformanceDefect::DecryptDeploymentIdReceiptInvalid => {
                let mut runner = proptest::test_runner::TestRunner::deterministic();
                let strat = protocol_products::deployment_identity::arb_malformed_deployment_id(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                );
                let tree = proptest::strategy::Strategy::new_tree(&strat, &mut runner)
                    .expect("malformed deployment id tree");
                deployment_id = proptest::strategy::ValueTree::current(&tree);
            }
            ConsumptionStageConformanceDefect::DecryptDeploymentOrGroupBindingMismatch => {
                group_index = GroupIndex::try_new(GroupIndexConstructorParams {
                    index: group_index.index().wrapping_add(1),
                })
                .expect("distinct group index");
                deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
                    view: Some(DeploymentIdView {
                        bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
                    }),
                    ..Default::default()
                });
            }
            ConsumptionStageConformanceDefect::DecryptPieceRangeCountMismatch => {
                decrypted_piece_range_count = decrypted_piece_range_count.wrapping_add(1);
            }
            ConsumptionStageConformanceDefect::DecryptPlaintextDisclosureModeMismatch => {
                plaintext = DecryptedPlaintextOutput::UnverifiedAbsent {
                    plaintext_slice: UnverifiedAbsentPlaintextSlice::try_new(
                        UnverifiedAbsentPlaintextSliceConstructorParams {
                            total_byte_length: 4,
                            slice_start: 0,
                            plaintext_bytes: vec![1, 2, 3, 4],
                        },
                    )
                    .expect("valid absent slice"),
                };
            }
            ConsumptionStageConformanceDefect::DecryptPlaintextSliceReceiptInvalid => {
                let mut runner = proptest::test_runner::TestRunner::deterministic();
                let form = MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                };
                let strat =
                    protocol_products::merkle_commitment::arb_malformed_merkle_verified_slice_product(
                        form,
                    );
                let tree = proptest::strategy::Strategy::new_tree(&strat, &mut runner)
                    .expect("malformed slice tree");
                let bad_slice = proptest::strategy::ValueTree::current(&tree);
                if let DecryptedPlaintextOutput::VerifiedPublic {
                    plaintext_slice, ..
                } = &mut plaintext
                {
                    *plaintext_slice = bad_slice;
                }
            }
            ConsumptionStageConformanceDefect::DecryptPlaintextRootBindingMismatch => {
                let wrong_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
                    bytes: [0xDD_u8; MERKLE_ROOT_BYTE_LENGTH],
                })
                .expect("wrong root");
                if let DecryptedPlaintextOutput::VerifiedPublic { plaintext_root, .. } =
                    &mut plaintext
                {
                    *plaintext_root = wrong_root;
                } else if let DecryptedPlaintextOutput::VerifiedKeyed { plaintext_root, .. } =
                    &mut plaintext
                {
                    *plaintext_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        bytes: [0xDD_u8; MERKLE_ROOT_BYTE_LENGTH],
                    })
                    .expect("wrong keyed root");
                }
            }
            ConsumptionStageConformanceDefect::AuthorizationPageOffsetMismatch
            | ConsumptionStageConformanceDefect::AuthorizationResultCountExceedsLimit
            | ConsumptionStageConformanceDefect::AuthorizationContextBindingMismatch
            | ConsumptionStageConformanceDefect::AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice
            | ConsumptionStageConformanceDefect::AuthorizedDecisionBelowMinimumTier
            | ConsumptionStageConformanceDefect::IntervalZeroizationActionMismatch
            | ConsumptionStageConformanceDefect::IntervalRetainedSingleUseFormsMismatch
            | ConsumptionStageConformanceDefect::SecretMaterialLeakedInDiagnostics => {}
        }
    }

    DecryptedPieceGroupOutput {
        deployment_id,
        group_index,
        plaintext,
        decrypted_piece_range_count,
    }
}
