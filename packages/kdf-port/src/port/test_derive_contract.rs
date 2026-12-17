//! Unit tests for the synchronous `dyn IKdfPort::derive` family-port contract.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_piece_group_key_product, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use crate::error::{
    KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParams,
    KdfErrorConstructorParamsOverrides, KdfReceiptFormMismatch, KdfRefusalDetail,
    KdfUnconsumedInputs, KdfUnconsumedKeyInput, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_error, build_synthetic_kdf_member_error,
};

use super::{
    BoundedPublicTranscriptContextOverrides, IKdfPort, KdfContextInput, KdfInputOverrides,
    KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayload, KdfPayloadOverrides, KdfPortParams,
    KdfPortParamsOverrides, KdfPortReturn, PairwiseSessionTranscriptContextOverrides,
    build_bounded_public_transcript_context, build_kdf_input, build_kdf_payload,
    build_kdf_port_params, build_pairwise_session_transcript_context,
};

struct ContractHarnessKdfPort {
    member: KdfIdentifier,
    refusal_detail_code: u16,
}

impl ContractHarnessKdfPort {
    fn commit_key_input(key_input: KdfKeyInput) {
        match key_input {
            KdfKeyInput::MultiUseSecret(_) | KdfKeyInput::MultiUseEncapsulatedKey(_) => {}
            KdfKeyInput::SingleUseSecret(wrapper) => {
                let receipt = wrapper
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .expect("accepted KDF key input commits under OutputEmission");
                assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
            }
            KdfKeyInput::SingleUseEncapsulatedKey(product) => {
                let receipt = product
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .expect("accepted single-use encapsulated key commits under OutputEmission");
                assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
            }
        }
    }

    fn emit_target_output(target_form: KdfOutputFormDescriptor) -> KdfOutput {
        match target_form {
            KdfOutputFormDescriptor::MultiUseSecret { secret_form } => KdfOutput::MultiUseSecret(
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: None,
                }),
            ),
            KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
                KdfOutput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: None,
                    },
                ))
            }
            KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                piece_group_key_form,
            } => KdfOutput::MultiUsePieceGroupKey(build_piece_group_key_product(
                PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(piece_group_key_form),
                    view: None,
                },
            )),
            KdfOutputFormDescriptor::SingleUsePieceGroupKey {
                piece_group_key_form,
            } => KdfOutput::SingleUsePieceGroupKey(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(piece_group_key_form),
                    view: None,
                },
            )),
            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            } => KdfOutput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
                EncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(encapsulated_key_form),
                    view: None,
                },
            )),
            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => KdfOutput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(encapsulated_key_form),
                    view: None,
                },
            )),
        }
    }
}

impl IKdfPort for ContractHarnessKdfPort {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let stage_key = *payload.stage_key();
        let domain_profile = params.domain_profile();
        let Some(slot_forms) = payload.slot_forms() else {
            return Err(KdfError::try_new(KdfErrorConstructorParams {
                disposition: KdfDisposition::ValueRefusal,
                member: Some(self.member),
                domain_profile: Some(domain_profile),
                stage_key: Some(stage_key),
                cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            })
            .expect("valid pre-decode ResumeByKey KdfError"));
        };
        if !params.admits_member(self.member) {
            return Err(KdfError::try_new(KdfErrorConstructorParams {
                disposition: KdfDisposition::ValueRefusal,
                member: Some(self.member),
                domain_profile: Some(domain_profile),
                stage_key: Some(stage_key),
                cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReceiptFormRefusal {
                    expected_slot: KdfInputSlot::PrimaryKey,
                    mismatch: KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                        target_output_form: params.target_output_form(),
                        piece_group_key_form: None,
                        requested_width: params.output_width(),
                    },
                }),
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            })
            .expect("valid pre-decode member confinement KdfError"));
        }
        match (
            params.operation_mode().requires_secondary_key(),
            slot_forms.secondary_key,
        ) {
            (false, Some(received_form)) => {
                return Err(KdfError::try_new(KdfErrorConstructorParams {
                    disposition: KdfDisposition::ValueRefusal,
                    member: Some(self.member),
                    domain_profile: Some(domain_profile),
                    stage_key: Some(stage_key),
                    cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReceiptFormRefusal {
                        expected_slot: KdfInputSlot::SecondaryKey,
                        mismatch: KdfReceiptFormMismatch::UnexpectedSecondaryKey {
                            operation_mode: params.operation_mode(),
                            received_form,
                        },
                    }),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                })
                .expect("valid pre-decode unexpected secondary key KdfError"));
            }
            (true, None) => {
                return Err(KdfError::try_new(KdfErrorConstructorParams {
                    disposition: KdfDisposition::ValueRefusal,
                    member: Some(self.member),
                    domain_profile: Some(domain_profile),
                    stage_key: Some(stage_key),
                    cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReceiptFormRefusal {
                        expected_slot: KdfInputSlot::SecondaryKey,
                        mismatch: KdfReceiptFormMismatch::MissingSecondaryKey {
                            operation_mode: params.operation_mode(),
                        },
                    }),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                })
                .expect("valid pre-decode missing secondary key KdfError"));
            }
            (false, None) | (true, Some(_)) => {}
        }

        let context_valid = match payload.input().map(|inp| &inp.derivation_context) {
            Some(KdfContextInput::BoundedPublicTranscript(ctx)) => ctx.is_within_declared_ceiling(),
            Some(KdfContextInput::PairwiseSessionTranscript(ctx)) => {
                ctx.is_non_empty_within_declared_ceiling()
            }
            Some(
                KdfContextInput::DeploymentPieceGroup(_)
                | KdfContextInput::SidecarParameterSetGroup(_)
                | KdfContextInput::DualKemCapsuleTranscript(_),
            ) => true,
            None => false,
        };
        if !context_valid {
            let member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
                member: Some(self.member),
                detail_code: Some(self.refusal_detail_code),
            });
            return Err(KdfError::try_new(KdfErrorConstructorParams {
                disposition: KdfDisposition::ValueRefusal,
                member: Some(self.member),
                domain_profile: Some(domain_profile),
                stage_key: Some(stage_key),
                cause: KdfErrorCause::OpaqueMemberSource(Box::new(member_err)),
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            })
            .expect("valid post-acceptance opaque member source KdfError"));
        }

        let KdfInvocationEnvelope::Fresh(boxed_input) = payload.envelope else {
            return Err(KdfError::try_new(KdfErrorConstructorParams {
                disposition: KdfDisposition::ValueRefusal,
                member: Some(self.member),
                domain_profile: Some(domain_profile),
                stage_key: Some(stage_key),
                cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: KdfUnconsumedInputs::empty(),
            })
            .expect("unreachable ResumeByKey fallback"));
        };
        let input = *boxed_input;
        Self::commit_key_input(input.primary_key);
        if let Some(secondary) = input.secondary_key {
            Self::commit_key_input(secondary);
        }
        Ok(Self::emit_target_output(params.target_output_form()))
    }
}

/// Covers: CR-05, CR-11, BRANCH-DERIVE-PRE-DECODE-REFUSAL-RECOVERING-SINGLE-USE-INPUTS
/// Contract: dyn IKdfPort::derive refuses ResumeByKey and unaccepted pre-decode Fresh receipts with ValueRefusal and FamilyRefusal, recovering all single-use key inputs unchanged by move via KdfError::into_unconsumed_inputs.
/// Arrange: a classical Blake3Keyed port behind &dyn IKdfPort, a ResumeByKey payload, and a single-key PublisherRoot Fresh payload erroneously supplying both primary and secondary single-use keys.
/// Act: invoke port.derive(params, payload) through &dyn IKdfPort on both pre-decode refusal cases and extract unconsumed_inputs by move.
/// Assert: both outcomes match whole expected outer KdfError instances (ValueRefusal, FamilyRefusal) and into_unconsumed_inputs recovers empty inputs on ResumeByKey and both intact single-use keys on Fresh refusal.
#[test]
fn dyn_kdf_port_derive_pre_decode_refusal_recovers_all_single_use_inputs() {
    // Arrange
    let port: &dyn IKdfPort = &ContractHarnessKdfPort {
        member: KdfIdentifier::Blake3Keyed,
        refusal_detail_code: 404_u16,
    };
    let params = build_kdf_port_params(KdfPortParamsOverrides::default());
    let resume_payload = build_kdf_payload(KdfPayloadOverrides {
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
        ..KdfPayloadOverrides::default()
    });
    let expected_resume_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        member: Some(Some(KdfIdentifier::Blake3Keyed)),
        domain_profile: Some(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: Some(Some(*resume_payload.stage_key())),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::KeyPayloadMismatch,
        )),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });

    let secondary_form = KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
    };
    let fresh_payload = build_kdf_payload(KdfPayloadOverrides {
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                ))),
                secondary_key: Some(Some(KdfKeyInput::SingleUseEncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    ),
                ))),
                derivation_context: None,
            },
        )))),
        ..KdfPayloadOverrides::default()
    });
    let expected_unconsumed = KdfUnconsumedInputs {
        primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        )),
        secondary_key: Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        )),
    };
    let expected_fresh_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        member: Some(Some(KdfIdentifier::Blake3Keyed)),
        domain_profile: Some(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: Some(Some(*fresh_payload.stage_key())),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::ReceiptFormRefusal {
                expected_slot: KdfInputSlot::SecondaryKey,
                mismatch: KdfReceiptFormMismatch::UnexpectedSecondaryKey {
                    operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                    received_form: secondary_form,
                },
            },
        )),
        unconsumed_inputs: Some(KdfUnconsumedInputs {
            primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )),
            secondary_key: Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        view: None,
                    },
                ),
            )),
        }),
    });

    // Act
    let actual_resume_err = port
        .derive(params.clone(), resume_payload)
        .expect_err("ResumeByKey must be refused before decode");
    let actual_fresh_err = port
        .derive(params, fresh_payload)
        .expect_err("Unexpected secondary key must be refused before decode");

    // Assert
    assert_eq!(actual_resume_err, expected_resume_err);
    assert_eq!(
        actual_resume_err.into_unconsumed_inputs(),
        KdfUnconsumedInputs::empty()
    );
    assert_eq!(actual_fresh_err, expected_fresh_err);
    assert_eq!(
        actual_fresh_err.into_unconsumed_inputs(),
        expected_unconsumed
    );
} // dyn_kdf_port_derive_pre_decode_refusal_recovers_all_single_use_inputs

/// Covers: CR-05, CR-11, BRANCH-DERIVE-POST-ACCEPTANCE-MEMBER-REFUSAL-OPAQUE-SOURCE
/// Contract: when a post-acceptance member validation fails prior to single-use commit, dyn IKdfPort::derive wraps the typed member error inside OpaqueMemberSource under ValueRefusal and recovers all unconsumed single-use inputs by move.
/// Arrange: a Kmac256 port behind &dyn IKdfPort, a PairingKemHedgeSeed plan requiring PairwiseSessionTranscript, and a Fresh payload carrying an empty PairwiseSessionTranscript alongside a single-use primary key.
/// Act: invoke port.derive(params, payload), assert whole outer KdfError equality, downcast the opaque member error by reference, and extract unconsumed_inputs by move.
/// Assert: outer error equals expected KdfError, downcast_member_source::<SyntheticKdfMemberError>() recovers the exact member error, and into_unconsumed_inputs recovers the intact single-use primary key.
#[test]
fn dyn_kdf_port_derive_post_acceptance_member_refusal_preserves_opaque_source_and_single_use_inputs()
 {
    // Arrange
    let port: &dyn IKdfPort = &ContractHarnessKdfPort {
        member: KdfIdentifier::Kmac256,
        refusal_detail_code: 919_u16,
    };
    let params = build_kdf_port_params(KdfPortParamsOverrides {
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::PairingKemHedgeSeed),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: KDF_OUTPUT_256_BYTES,
                    },
                }),
                ..KdfPlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let payload = build_kdf_payload(KdfPayloadOverrides {
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                ))),
                secondary_key: Some(None),
                derivation_context: Some(KdfContextInput::PairwiseSessionTranscript(
                    build_pairwise_session_transcript_context(
                        PairwiseSessionTranscriptContextOverrides {
                            transcript_bytes: Some(Vec::new()),
                        },
                    ),
                )),
            },
        )))),
        ..KdfPayloadOverrides::default()
    });
    let expected_member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(919_u16),
    });
    let expected_unconsumed = KdfUnconsumedInputs {
        primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        )),
        secondary_key: None,
    };
    let expected_outer_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        member: Some(Some(KdfIdentifier::Kmac256)),
        domain_profile: Some(Some(KdfDomainProfile::PairingKemHedgeSeed)),
        stage_key: Some(Some(*payload.stage_key())),
        cause: Some(KdfErrorCause::OpaqueMemberSource(Box::new(
            expected_member_err.clone(),
        ))),
        unconsumed_inputs: Some(KdfUnconsumedInputs {
            primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )),
            secondary_key: None,
        }),
    });

    // Act
    let actual_err = port
        .derive(params, payload)
        .expect_err("empty pairwise session transcript must raise post-acceptance member refusal");

    // Assert
    assert_eq!(actual_err, expected_outer_err);
    assert_eq!(
        actual_err.downcast_member_source::<SyntheticKdfMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(actual_err.into_unconsumed_inputs(), expected_unconsumed);
} // dyn_kdf_port_derive_post_acceptance_member_refusal_preserves_opaque_source_and_single_use_inputs

/// Covers: CR-05, CR-11, BRANCH-DERIVE-COMMIT-SINGLE-USE-AND-EMIT-TARGET-OUTPUT
/// Contract: on an accepted Fresh input, dyn IKdfPort::derive commits single-use primary and secondary key inputs once under SingleUseCommitMode::OutputEmission and emits Ok(KdfOutput) matching params.target_output_form().
/// Arrange: a Kmac256 port behind Box<dyn IKdfPort>, a Q17gHybridKem DualPrfCombine plan targeting a 32-byte SingleUsePieceGroupKey, and a Fresh payload carrying both a SingleUseSecret primary key and a SingleUseEncapsulatedKey secondary key.
/// Act: invoke boxed_port.derive(params.clone(), payload).
/// Assert: returns Ok(output) whose form_descriptor() equals params.target_output_form() and equals the expected SingleUsePieceGroupKey KdfOutput under constant-time equality.
#[test]
fn dyn_kdf_port_derive_commits_single_use_keys_and_emits_target_output() {
    // Arrange
    let boxed_port: Box<dyn IKdfPort> = Box::new(ContractHarnessKdfPort {
        member: KdfIdentifier::Kmac256,
        refusal_detail_code: 0_u16,
    });
    let target_form = KdfOutputFormDescriptor::SingleUsePieceGroupKey {
        piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
    };
    let params = build_kdf_port_params(KdfPortParamsOverrides {
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                operation_mode: Some(KdfOperationMode::DualPrfCombine),
                domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                target_output_form: Some(target_form),
                ..KdfPlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let payload = build_kdf_payload(KdfPayloadOverrides {
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                ))),
                secondary_key: Some(Some(KdfKeyInput::SingleUseEncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
                    ),
                ))),
                derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                    build_bounded_public_transcript_context(
                        BoundedPublicTranscriptContextOverrides::default(),
                    ),
                )),
            },
        )))),
        ..KdfPayloadOverrides::default()
    });
    let expected_output =
        KdfOutput::SingleUsePieceGroupKey(build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: None,
            },
        ));

    // Act
    let actual_output = boxed_port
        .derive(params.clone(), payload)
        .expect("accepted dual-PRF Fresh input derives target output");

    // Assert
    assert_eq!(actual_output.form_descriptor(), params.target_output_form());
    assert_eq!(actual_output, expected_output);
} // dyn_kdf_port_derive_commits_single_use_keys_and_emits_target_output
