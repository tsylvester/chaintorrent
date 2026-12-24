//! Private `IEnvelopePort::verify_pop` execution logic and exhaustive algebraic-error mapping for [`super::ElgamalBls12_381ArkworksConcrete`].

use envelope_port::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use envelope_port::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeInputSlot,
    EnvelopeOperation, EnvelopeStagePlanParams, PairwiseVerifyPopInputForms,
    RecipientVerifyPopInputForms, VerifiedPopFormDescriptor,
};
use envelope_port::error::{EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation, EnvelopeVerifyPopOutput,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams,
    RecipientVerifyPopOutput,
};
use pairing_protocol_capability::elgamal_envelope::{
    DecodePopProofProductParams, DecodePopProofProductPayload, DecodePublicKeyProductParams,
    DecodePublicKeyProductPayload, ElGamalEnvelopeError, ElGamalPopContext,
    ElGamalPopContextConstructorParams, ElGamalPopPrincipalBytes, IElGamalEnvelopeCapability,
    VerifySchnorrPopParams, VerifySchnorrPopPayload,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, PopStatementFormDescriptor,
    PopStatementProductReceiptParams, PopStatementView,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentReceiptParams;

use crate::error::ElgamalBls12_381RefusalDetail;

use super::acceptance_map::{
    map_composition_refusal, member_cause_error, member_refusal_error, receipt_form_refusal_error,
};
use super::inner_ports::compute_public_key_digest;
use super::interface::{ElgamalBls12_381ArkworksConcrete, InternalVerifyPopReturn};

pub(super) const fn map_decode_pk_error(
    error: &ElGamalEnvelopeError,
) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::IdentityPublicKeyElement { .. } => {
            ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            }
        }
        ElGamalEnvelopeError::EnvelopeForms(_) => {
            ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            }
        }
        ElGamalEnvelopeError::SecretWrapper(_)
        | ElGamalEnvelopeError::SingleUseWrapper(_)
        | ElGamalEnvelopeError::CredentialForms(_)
        | ElGamalEnvelopeError::PairingCapability(_)
        | ElGamalEnvelopeError::ScalarHash(_)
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
            ElgamalBls12_381RefusalDetail::MalformedGroupElement {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            }
        }
    }
}

pub(super) const fn map_decode_pop_error(
    error: &ElGamalEnvelopeError,
) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::IdentityPopCommitmentElement { .. } => {
            ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::PopStatement,
            }
        }
        ElGamalEnvelopeError::ZeroSchnorrPopResponse { .. } => {
            ElgamalBls12_381RefusalDetail::InvalidSchnorrPop
        }
        ElGamalEnvelopeError::EnvelopeForms(_) => {
            ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                slot: EnvelopeInputSlot::PopStatement,
            }
        }
        ElGamalEnvelopeError::SecretWrapper(_)
        | ElGamalEnvelopeError::SingleUseWrapper(_)
        | ElGamalEnvelopeError::CredentialForms(_)
        | ElGamalEnvelopeError::PairingCapability(_)
        | ElGamalEnvelopeError::ScalarHash(_)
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
        | ElGamalEnvelopeError::ZeroPopContextComponent { .. }
        | ElGamalEnvelopeError::ZeroPopSignerSchemeId
        | ElGamalEnvelopeError::PopTranscriptLengthOverflow { .. }
        | ElGamalEnvelopeError::SecretKeyPublicKeyMismatch { .. }
        | ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop
        | ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop
        | ElGamalEnvelopeError::SchnorrPopVerificationFailed { .. }
        | ElGamalEnvelopeError::DuplicateWrapCoinScalars
        | ElGamalEnvelopeError::IdentityCredentialElement { .. }
        | ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { .. }
        | ElGamalEnvelopeError::IdentityRecoveredCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::MalformedGroupElement {
                slot: EnvelopeInputSlot::PopStatement,
            }
        }
    }
}

pub(super) const fn map_verify_pop_error(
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
            ElgamalBls12_381RefusalDetail::InvalidSchnorrPop
        }
    }
}

const fn verify_pop_plan_to_stage(plan: EnvelopeVerifyPopPlanParams) -> EnvelopeStagePlanParams {
    match plan {
        EnvelopeVerifyPopPlanParams::RecipientDelivery(p) => {
            EnvelopeStagePlanParams::RecipientVerifyPop(p)
        }
        EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(p) => {
            EnvelopeStagePlanParams::PairwiseVerifyPop(p)
        }
    }
}

fn verify_pop_input_forms(input: &EnvelopeVerifyPopInput) -> EnvelopeInputForms {
    match input {
        EnvelopeVerifyPopInput::RecipientDelivery(rec) => {
            EnvelopeInputForms::RecipientVerifyPop(RecipientVerifyPopInputForms {
                recipient_public_key_form: rec.recipient_public_key.form_descriptor(),
                pop_statement_form: rec.pop_statement.form_descriptor(),
                compatibility_suite_form: rec.compatibility_suite.form_descriptor(),
                recipient_principal_form: rec.recipient_principal.form_descriptor(),
                signer_key_commitment_form: rec.signer_key_commitment.form_descriptor(),
            })
        }
        EnvelopeVerifyPopInput::PairwiseDevicePairing(pw) => {
            EnvelopeInputForms::PairwiseVerifyPop(PairwiseVerifyPopInputForms {
                recipient_public_key_form: pw.recipient_public_key.form_descriptor(),
                pop_statement_form: pw.pop_statement.form_descriptor(),
                reader_pq_anchor_form: pw.reader_pq_anchor.form_descriptor(),
            })
        }
    }
}

impl ElgamalBls12_381ArkworksConcrete {
    pub(super) async fn execute_verify_pop(
        &self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> InternalVerifyPopReturn {
        let EnvelopeVerifyPopInvocation::Fresh(input) = payload.invocation else {
            return Err(receipt_form_refusal_error(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::VerifyPop,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let input_forms = verify_pop_input_forms(&input);
        if let Err(refusal) = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.member_declaration().clone(),
                plan_params: verify_pop_plan_to_stage(params.plan_params),
            },
            EnvelopeAcceptancePayload { input_forms },
        ) {
            return Err(receipt_form_refusal_error(
                map_composition_refusal(refusal, input_forms),
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }
        let (
            EnvelopeVerifyPopPlanParams::RecipientDelivery(plan),
            EnvelopeVerifyPopInput::RecipientDelivery(rec_input),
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
        let op = EnvelopeOperation::VerifyPop;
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
        let EnvelopePublicKeyView::ElGamalBls12_381Recipient(pk_view) = rec_input
            .recipient_public_key
            .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                accepted_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::RecipientPublicKey,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?
        else {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientPublicKey,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let PopStatementView::SchnorrBls12_381Pop(pop_view) = rec_input
            .pop_statement
            .decode_receipt(PopStatementProductReceiptParams {
                accepted_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::PopStatement,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?
        else {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::PopStatement,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };

        if pk_view.suite_id != rec_input.compatibility_suite
            || pop_view.suite_id != rec_input.compatibility_suite
            || pop_view.recipient_principal != rec_input.recipient_principal
            || pop_view.signer_key_commitment != rec_input.signer_key_commitment
        {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }

        let computed_public_key_digest = compute_public_key_digest(
            &self.hashing_deps,
            payload.idempotency_key,
            &suite_view.bytes,
            &pk_view.pk1_g1,
            &pk_view.pk2_g2,
        )
        .map_err(|cause| {
            member_cause_error(op, cause, EnvelopeUnconsumedSingleUseInputs::empty())
        })?;
        let pk_material = self
            .capability
            .decode_public_key_product(
                DecodePublicKeyProductParams {
                    expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                },
                DecodePublicKeyProductPayload {
                    public_key_product: &rec_input.recipient_public_key,
                },
            )
            .map_err(|err| {
                member_refusal_error(
                    op,
                    map_decode_pk_error(&err),
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let pop_material = self
            .capability
            .decode_pop_proof_product(
                DecodePopProofProductParams {
                    expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                },
                DecodePopProofProductPayload {
                    pop_statement_product: &rec_input.pop_statement,
                },
            )
            .map_err(|err| {
                member_refusal_error(
                    op,
                    map_decode_pop_error(&err),
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        if pop_view.public_key_digest != computed_public_key_digest {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }
        let pop_context = ElGamalPopContext::try_new(ElGamalPopContextConstructorParams {
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            suite_id_bytes: suite_view.bytes,
            recipient_principal: ElGamalPopPrincipalBytes::Evm20(evm_principal.bytes),
            signer_scheme_id: signer_view.scheme_id.wire_code(),
            signer_key_commitment_bytes: signer_view.commitment,
            public_key_digest: computed_public_key_digest,
        })
        .map_err(|_| {
            member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
                EnvelopeUnconsumedSingleUseInputs::empty(),
            )
        })?;
        let _verified = self
            .capability
            .verify_schnorr_pop(
                VerifySchnorrPopParams {
                    envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                },
                VerifySchnorrPopPayload {
                    public_key: &pk_material,
                    pop_context: &pop_context,
                    pop_proof: &pop_material,
                },
            )
            .map_err(|err| {
                member_refusal_error(
                    op,
                    map_verify_pop_error(&err),
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;

        Ok(EnvelopeVerifyPopOutput::RecipientDelivery(
            RecipientVerifyPopOutput {
                verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                    algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    signer_commitment_form: plan.signer_commitment_form,
                },
                recipient_public_key: rec_input.recipient_public_key,
                compatibility_suite: rec_input.compatibility_suite,
                recipient_principal: rec_input.recipient_principal,
                signer_key_commitment: rec_input.signer_key_commitment,
            },
        ))
    }
}
