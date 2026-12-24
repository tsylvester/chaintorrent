//! Private `IEnvelopePort::generate_keys` execution logic and exhaustive algebraic-error mapping for [`super::ElgamalBls12_381ArkworksConcrete`].

use envelope_port::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use envelope_port::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeInputSlot,
    EnvelopeOperation, EnvelopeOutputSlot, EnvelopeStagePlanParams, MAX_KEY_GENERATION_SEED_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES, PairwiseGenerateKeysInputForms, RecipientGenerateKeysInputForms,
};
use envelope_port::error::{EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams,
    RecipientGenerateKeysOutput,
};
use pairing_protocol_capability::elgamal_envelope::{
    DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload, ElGamalEnvelopeError,
    ElGamalPopContext, ElGamalPopContextConstructorParams, ElGamalPopPrincipalBytes,
    IElGamalEnvelopeCapability, ProveSchnorrPopParams, ProveSchnorrPopPayload,
    SecretScalarMaterialInput,
};
use protocol_products::credential_forms::{BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams, PrincipalIdReceiptParams,
    PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381PublicKeyView, ElGamalRecipientSecretKeyView, EnvelopeAlgebraIdentifier,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView, PopStatementFormDescriptor,
    PopStatementProduct, PopStatementProductConstructorParams, PopStatementView,
    SchnorrBls12_381PopStatementView,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentReceiptParams;

use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::acceptance_map::{
    map_composition_refusal, member_cause_error, member_refusal_error, receipt_form_refusal_error,
};
use super::inner_ports::{
    compute_public_key_digest, draw_pop_nonce_seed, expand_keygen_scalar_seed,
};
use super::interface::{
    ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_CHILD_LABEL, ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG,
    ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_CHILD_LABEL, ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG,
    ELGAMAL_BLS12_381_POP_NONCE_K1_CHILD_LABEL, ELGAMAL_BLS12_381_POP_NONCE_K2_CHILD_LABEL,
    ElgamalBls12_381ArkworksConcrete, InternalGenerateKeysReturn, KeygenUnitReturn,
    PublicKeyEncodeReturn,
};

pub(super) fn validate_keygen_seed_bounds(seed_byte_length: usize) -> KeygenUnitReturn {
    if !(MIN_KEY_GENERATION_SEED_BYTES..=MAX_KEY_GENERATION_SEED_BYTES).contains(&seed_byte_length)
    {
        return Err(ElgamalBls12_381ArkworksError::new(
            ElgamalBls12_381ArkworksErrorConstructorParams {
                operation: EnvelopeOperation::GenerateKeys,
                cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                    ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds {
                        actual_byte_length: seed_byte_length,
                        min_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                        max_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
                    },
                ),
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
        ));
    }
    Ok(())
}

pub(super) const fn map_prove_pop_error(
    error: &ElGamalEnvelopeError,
) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::ScalarHash(_) => ElgamalBls12_381RefusalDetail::HashToScalarFailed,
        ElGamalEnvelopeError::SecretWrapper(_)
        | ElGamalEnvelopeError::SingleUseWrapper(_)
        | ElGamalEnvelopeError::CredentialForms(_)
        | ElGamalEnvelopeError::EnvelopeForms(_)
        | ElGamalEnvelopeError::PairingCapability(_)
        | ElGamalEnvelopeError::UnknownIdentifierName { .. }
        | ElGamalEnvelopeError::ScalarHashAlgorithmMismatch { .. }
        | ElGamalEnvelopeError::ScalarModulusDisagreesWithCurve { .. }
        | ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { .. }
        | ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { .. }
        | ElGamalEnvelopeError::CurveDisagreement { .. }
        | ElGamalEnvelopeError::EnvelopeAlgebraDisagreement { .. }
        | ElGamalEnvelopeError::NonPairingCredentialForm { .. }
        | ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra { .. }
        | ElGamalEnvelopeError::CredentialFormDisagreement { .. }
        | ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra { .. }
        | ElGamalEnvelopeError::InconsistentMaterialEncoding
        | ElGamalEnvelopeError::PublicSingleUseSeedRejected { .. }
        | ElGamalEnvelopeError::SecretSeedFormMismatch { .. }
        | ElGamalEnvelopeError::DuplicateRecipientSecretScalars
        | ElGamalEnvelopeError::DuplicatePopNonceScalars
        | ElGamalEnvelopeError::IdentityPublicKeyElement { .. }
        | ElGamalEnvelopeError::IdentityPopCommitmentElement { .. }
        | ElGamalEnvelopeError::ZeroPopContextComponent { .. }
        | ElGamalEnvelopeError::ZeroPopSignerSchemeId
        | ElGamalEnvelopeError::PopTranscriptLengthOverflow { .. }
        | ElGamalEnvelopeError::SecretKeyPublicKeyMismatch { .. }
        | ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop
        | ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop
        | ElGamalEnvelopeError::ZeroSchnorrPopResponse { .. }
        | ElGamalEnvelopeError::SchnorrPopVerificationFailed { .. }
        | ElGamalEnvelopeError::DuplicateWrapCoinScalars
        | ElGamalEnvelopeError::IdentityCredentialElement { .. }
        | ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { .. }
        | ElGamalEnvelopeError::IdentityRecoveredCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial
        }
    }
}

pub(super) fn encode_generated_public_key(
    suite_id: CompatibilitySuiteId,
    pk1_slice: &[u8],
    pk2_slice: &[u8],
) -> PublicKeyEncodeReturn {
    let encode_err = || {
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::GenerateKeys,
            cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::GeneratedPublicKey,
                },
            ),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    };
    let pk1_g1: [u8; BLS12_381_EIP2537_G1_BYTES] =
        pk1_slice.try_into().map_err(|_| encode_err())?;
    let pk2_g2: [u8; BLS12_381_EIP2537_G2_BYTES] =
        pk2_slice.try_into().map_err(|_| encode_err())?;
    EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
        form_descriptor: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
        view: EnvelopePublicKeyView::ElGamalBls12_381Recipient(ElGamalBls12_381PublicKeyView {
            suite_id,
            pk1_g1,
            pk2_g2,
        }),
    })
    .map_err(|_| encode_err())
}

const fn keygen_plan_to_stage(plan: EnvelopeGenerateKeysPlanParams) -> EnvelopeStagePlanParams {
    match plan {
        EnvelopeGenerateKeysPlanParams::RecipientDelivery(p) => {
            EnvelopeStagePlanParams::RecipientGenerateKeys(p)
        }
        EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(p) => {
            EnvelopeStagePlanParams::PairwiseGenerateKeys(p)
        }
    }
}

fn keygen_input_forms(input: &EnvelopeGenerateKeysInput) -> EnvelopeInputForms {
    match input {
        EnvelopeGenerateKeysInput::RecipientDelivery(rec) => {
            EnvelopeInputForms::RecipientGenerateKeys(RecipientGenerateKeysInputForms {
                key_generation_seed_form: rec.key_generation_seed.form_descriptor(),
                compatibility_suite_form: rec.compatibility_suite.form_descriptor(),
                recipient_principal_form: rec.recipient_principal.form_descriptor(),
                signer_key_commitment_form: rec.signer_key_commitment.form_descriptor(),
            })
        }
        EnvelopeGenerateKeysInput::PairwiseDevicePairing(pw) => {
            EnvelopeInputForms::PairwiseGenerateKeys(PairwiseGenerateKeysInputForms {
                key_generation_seed_form: pw.key_generation_seed.form_descriptor(),
                reader_pq_anchor_form: pw.reader_pq_anchor.form_descriptor(),
            })
        }
    }
}

impl ElgamalBls12_381ArkworksConcrete {
    pub(super) async fn execute_generate_keys(
        &self,
        params: EnvelopeGenerateKeysParams,
        payload: EnvelopeGenerateKeysPayload,
    ) -> InternalGenerateKeysReturn {
        let EnvelopeGenerateKeysInvocation::Fresh(input) = payload.invocation else {
            return Err(receipt_form_refusal_error(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::GenerateKeys,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let input_forms = keygen_input_forms(&input);
        if let Err(refusal) = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.member_declaration().clone(),
                plan_params: keygen_plan_to_stage(params.plan_params),
            },
            EnvelopeAcceptancePayload { input_forms },
        ) {
            return Err(receipt_form_refusal_error(
                map_composition_refusal(refusal, input_forms),
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }
        let (
            EnvelopeGenerateKeysPlanParams::RecipientDelivery(plan),
            EnvelopeGenerateKeysInput::RecipientDelivery(rec_input),
        ) = (params.plan_params, input)
        else {
            return Err(receipt_form_refusal_error(
                EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    expected_role: EnvelopeChannelRole::RecipientDelivery,
                    received_role: EnvelopeChannelRole::PairwiseDevicePairing,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let op = EnvelopeOperation::GenerateKeys;
        let suite_view = rec_input
            .compatibility_suite
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: self.declaration.compatibility_suite_id_form(),
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::CompatibilitySuite,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let principal_view = rec_input
            .recipient_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: self.declaration.admitted_principal_form(),
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::RecipientPrincipal,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let PrincipalIdView::EvmBytes20(evm_principal) = principal_view else {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientPrincipal,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let signer_view = rec_input
            .signer_key_commitment
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: plan.signer_commitment_form,
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::SignerKeyCommitment,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        validate_keygen_seed_bounds(rec_input.key_generation_seed.expose_secret_bytes().len())
            .map_err(|err| Box::new(err.into_envelope_error()))?;

        let scalar_x_seed = expand_keygen_scalar_seed(
            &self.hashing_deps,
            payload.idempotency_key,
            ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG,
            ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_CHILD_LABEL,
            &suite_view.bytes,
            &rec_input.key_generation_seed,
        )
        .map_err(|cause| {
            member_cause_error(op, cause, EnvelopeUnconsumedSingleUseInputs::empty())
        })?;
        let scalar_y_seed = expand_keygen_scalar_seed(
            &self.hashing_deps,
            payload.idempotency_key,
            ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG,
            ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_CHILD_LABEL,
            &suite_view.bytes,
            &rec_input.key_generation_seed,
        )
        .map_err(|cause| {
            member_cause_error(op, cause, EnvelopeUnconsumedSingleUseInputs::empty())
        })?;
        let derived = self
            .capability
            .derive_recipient_keypair(
                DeriveRecipientKeypairParams {
                    envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                },
                DeriveRecipientKeypairPayload {
                    scalar_x_seed: SecretScalarMaterialInput::WideSecret(&scalar_x_seed),
                    scalar_y_seed: SecretScalarMaterialInput::WideSecret(&scalar_y_seed),
                },
            )
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        drop(scalar_x_seed);
        drop(scalar_y_seed);

        let pk1_g1: [u8; BLS12_381_EIP2537_G1_BYTES] = derived
            .public_key
            .pk1_g1_evm_bytes
            .as_slice()
            .try_into()
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::OutputProductEncode {
                        slot: EnvelopeOutputSlot::GeneratedPublicKey,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let pk2_g2: [u8; BLS12_381_EIP2537_G2_BYTES] = derived
            .public_key
            .pk2_g2_evm_bytes
            .as_slice()
            .try_into()
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::OutputProductEncode {
                        slot: EnvelopeOutputSlot::GeneratedPublicKey,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let public_key_digest = compute_public_key_digest(
            &self.hashing_deps,
            payload.idempotency_key,
            &suite_view.bytes,
            &pk1_g1,
            &pk2_g2,
        )
        .map_err(|cause| {
            member_cause_error(op, cause, EnvelopeUnconsumedSingleUseInputs::empty())
        })?;
        let pop_context = ElGamalPopContext::try_new(ElGamalPopContextConstructorParams {
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            suite_id_bytes: suite_view.bytes,
            recipient_principal: ElGamalPopPrincipalBytes::Evm20(evm_principal.bytes),
            signer_scheme_id: signer_view.scheme_id.wire_code(),
            signer_key_commitment_bytes: signer_view.commitment,
            public_key_digest,
        })
        .map_err(|_| {
            member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
                EnvelopeUnconsumedSingleUseInputs::empty(),
            )
        })?;

        let nonce_k1_seed = draw_pop_nonce_seed(
            &self.entropy_deps,
            payload.idempotency_key,
            ELGAMAL_BLS12_381_POP_NONCE_K1_CHILD_LABEL,
        )
        .await
        .map_err(|cause| {
            member_cause_error(op, cause, EnvelopeUnconsumedSingleUseInputs::empty())
        })?;
        let nonce_k2_seed = draw_pop_nonce_seed(
            &self.entropy_deps,
            payload.idempotency_key,
            ELGAMAL_BLS12_381_POP_NONCE_K2_CHILD_LABEL,
        )
        .await
        .map_err(|cause| {
            member_cause_error(op, cause, EnvelopeUnconsumedSingleUseInputs::empty())
        })?;
        let pop_proof = self
            .capability
            .prove_schnorr_pop(
                ProveSchnorrPopParams {
                    envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                },
                ProveSchnorrPopPayload {
                    public_key: &derived.public_key,
                    secret_key: &derived.secret_key,
                    pop_context: &pop_context,
                    nonce_k1_seed: SecretScalarMaterialInput::WideSecret(&nonce_k1_seed),
                    nonce_k2_seed: SecretScalarMaterialInput::WideSecret(&nonce_k2_seed),
                },
            )
            .map_err(|err| {
                member_refusal_error(
                    op,
                    map_prove_pop_error(&err),
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        drop(nonce_k1_seed);
        drop(nonce_k2_seed);

        let generated_public_key =
            encode_generated_public_key(rec_input.compatibility_suite.clone(), &pk1_g1, &pk2_g2)
                .map_err(|err| Box::new(err.into_envelope_error()))?;
        let generated_secret_key =
            EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
                form_descriptor: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                view: EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                    ElGamalRecipientSecretKeyView {
                        suite_id: rec_input.compatibility_suite.clone(),
                        scalar_x: derived.secret_key.scalar_x_secret.clone(),
                        scalar_y: derived.secret_key.scalar_y_secret.clone(),
                    },
                ),
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::OutputProductEncode {
                        slot: EnvelopeOutputSlot::GeneratedSecretKey,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let r1_g1: [u8; BLS12_381_EIP2537_G1_BYTES] = pop_proof
            .commitment_r1_g1_evm_bytes
            .as_slice()
            .try_into()
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::OutputProductEncode {
                        slot: EnvelopeOutputSlot::RegistrationPop,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let r2_g2: [u8; BLS12_381_EIP2537_G2_BYTES] = pop_proof
            .commitment_r2_g2_evm_bytes
            .as_slice()
            .try_into()
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::OutputProductEncode {
                        slot: EnvelopeOutputSlot::RegistrationPop,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let registration_pop = PopStatementProduct::try_new(PopStatementProductConstructorParams {
            form_descriptor: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            view: PopStatementView::SchnorrBls12_381Pop(SchnorrBls12_381PopStatementView {
                suite_id: rec_input.compatibility_suite,
                recipient_principal: rec_input.recipient_principal,
                signer_key_commitment: rec_input.signer_key_commitment,
                public_key_digest,
                commitment_r1_g1: r1_g1,
                response_s1: pop_proof.response_s1_be_bytes,
                commitment_r2_g2: r2_g2,
                response_s2: pop_proof.response_s2_be_bytes,
            }),
        })
        .map_err(|_| {
            member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::RegistrationPop,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            )
        })?;

        Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(
            RecipientGenerateKeysOutput {
                generated_public_key,
                generated_secret_key,
                registration_pop,
            },
        ))
    }
}
