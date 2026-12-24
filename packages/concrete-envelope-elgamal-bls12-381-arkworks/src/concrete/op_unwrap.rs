//! Private `IEnvelopePort::unwrap` execution logic and exhaustive algebraic-error mapping for [`super::ElgamalBls12_381ArkworksConcrete`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use envelope_port::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use envelope_port::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeInputSlot,
    EnvelopeOperation, EnvelopeOutputSlot, EnvelopeStagePlanParams, PairwiseUnwrapInputForms,
    RecipientUnwrapInputForms,
};
use envelope_port::error::{EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeUnwrapInput, EnvelopeUnwrapInvocation, EnvelopeUnwrapOutput, EnvelopeUnwrapParams,
    EnvelopeUnwrapPayload, EnvelopeUnwrapPlanParams, RecipientUnwrapOutput,
};
use pairing_protocol_capability::elgamal_envelope::{
    DecodeEnvelopeProductParams, DecodeEnvelopeProductPayload, DecodePublicKeyProductParams,
    DecodePublicKeyProductPayload, DecodeSecretKeyProductParams, DecodeSecretKeyProductPayload,
    ElGamalEnvelopeError, IElGamalEnvelopeCapability, UnwrapEnvelopeMaterialParams,
    UnwrapEnvelopeMaterialPayload,
};
use protocol_products::credential_forms::{
    BonehBoyenBls12_381CredentialMaterialView, CredentialForm, CredentialProduct,
    CredentialProductConstructorParams, CredentialProductFormDescriptor, CredentialView,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, ParameterSetDigest, ParameterSetDigestReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductReceiptParams, EnvelopeSecretKeyView,
    EnvelopeView,
};

use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::acceptance_map::{
    map_composition_refusal, member_cause_error, member_refusal_error, receipt_form_refusal_error,
};
use super::inner_ports::compute_public_key_digest;
use super::interface::{
    ElgamalBls12_381ArkworksConcrete, EncodeUnwrappedCredentialReturn, InternalUnwrapReturn,
};
use super::op_verify_pop::map_decode_pk_error;

pub(super) const fn map_decode_envelope_error(
    error: &ElGamalEnvelopeError,
) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { .. } => {
            ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::WrappedEnvelope,
            }
        }
        ElGamalEnvelopeError::EnvelopeForms(_) => {
            ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                slot: EnvelopeInputSlot::WrappedEnvelope,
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
        | ElGamalEnvelopeError::IdentityRecoveredCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::MalformedGroupElement {
                slot: EnvelopeInputSlot::WrappedEnvelope,
            }
        }
    }
}

const fn map_decode_secret_key_error(
    error: &ElGamalEnvelopeError,
) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::SecretKeyPublicKeyMismatch { .. } => {
            ElgamalBls12_381RefusalDetail::KeyPairMismatch
        }
        ElGamalEnvelopeError::SecretWrapper(_)
        | ElGamalEnvelopeError::SingleUseWrapper(_)
        | ElGamalEnvelopeError::CredentialForms(_)
        | ElGamalEnvelopeError::EnvelopeForms(_)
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
        | ElGamalEnvelopeError::IdentityPopCommitmentElement { .. }
        | ElGamalEnvelopeError::ZeroPopContextComponent { .. }
        | ElGamalEnvelopeError::ZeroPopSignerSchemeId
        | ElGamalEnvelopeError::PopTranscriptLengthOverflow { .. }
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

const fn map_unwrap_material_error(error: &ElGamalEnvelopeError) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::IdentityRecoveredCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::TrivialTargetElement
        }
        ElGamalEnvelopeError::SecretWrapper(_) => {
            ElgamalBls12_381RefusalDetail::OutputProductEncode {
                slot: EnvelopeOutputSlot::DecryptedCredential,
            }
        }
        ElGamalEnvelopeError::SingleUseWrapper(_)
        | ElGamalEnvelopeError::CredentialForms(_)
        | ElGamalEnvelopeError::EnvelopeForms(_)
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
        | ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { .. } => {
            ElgamalBls12_381RefusalDetail::MalformedCiphertext
        }
    }
}

pub(super) fn encode_unwrapped_credential(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
    point_a_g1: SecretWrapper,
    point_b_g2: SecretWrapper,
) -> EncodeUnwrappedCredentialReturn {
    let encode_err = || {
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::Unwrap,
            cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::DecryptedCredential,
                },
            ),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    };
    let inner = BonehBoyenBls12_381CredentialMaterialView {
        parameter_set_digest,
        point_a_g1,
        point_b_g2,
    };
    let form_descriptor = CredentialProductFormDescriptor::from_credential_form(credential_form);
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => CredentialView::BonehBoyenBls12_381Asset(inner),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            CredentialView::BonehBoyenBls12_381Entitlement(inner)
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement => return Err(encode_err()),
    };
    CredentialProduct::try_new(CredentialProductConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|_| encode_err())
}

const fn unwrap_plan_to_stage(plan: EnvelopeUnwrapPlanParams) -> EnvelopeStagePlanParams {
    match plan {
        EnvelopeUnwrapPlanParams::RecipientDelivery(p) => {
            EnvelopeStagePlanParams::RecipientUnwrap(p)
        }
        EnvelopeUnwrapPlanParams::PairwiseDevicePairing(p) => {
            EnvelopeStagePlanParams::PairwiseUnwrap(p)
        }
    }
}

fn unwrap_input_forms(input: &EnvelopeUnwrapInput) -> EnvelopeInputForms {
    match input {
        EnvelopeUnwrapInput::RecipientDelivery(rec) => {
            EnvelopeInputForms::RecipientUnwrap(RecipientUnwrapInputForms {
                recipient_secret_key_form: rec.recipient_secret_key.form_descriptor(),
                recipient_public_key_form: rec.recipient_public_key.form_descriptor(),
                parameter_set_digest_form: rec.parameter_set_digest.form_descriptor(),
                wrapped_envelope_form: rec.wrapped_envelope.form_descriptor(),
            })
        }
        EnvelopeUnwrapInput::PairwiseDevicePairing(pw) => {
            EnvelopeInputForms::PairwiseUnwrap(PairwiseUnwrapInputForms {
                recipient_secret_key_form: pw.recipient_secret_key.form_descriptor(),
                recipient_public_key_form: pw.recipient_public_key.form_descriptor(),
                root_pq_anchor_form: pw.root_pq_anchor.form_descriptor(),
                reader_pq_anchor_form: pw.reader_pq_anchor.form_descriptor(),
                wrapped_envelope_form: pw.wrapped_envelope.form_descriptor(),
            })
        }
    }
}

const fn bls12_381_envelope_form(
    credential_form: CredentialForm,
) -> Option<EnvelopeProductFormDescriptor> {
    match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal)
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal)
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement => None,
    }
}

impl ElgamalBls12_381ArkworksConcrete {
    pub(super) async fn execute_unwrap(
        &self,
        params: EnvelopeUnwrapParams,
        payload: EnvelopeUnwrapPayload,
    ) -> InternalUnwrapReturn {
        let EnvelopeUnwrapInvocation::Fresh(input) = payload.invocation else {
            return Err(receipt_form_refusal_error(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Unwrap,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let input_forms = unwrap_input_forms(&input);
        if let Err(refusal) = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.member_declaration().clone(),
                plan_params: unwrap_plan_to_stage(params.plan_params),
            },
            EnvelopeAcceptancePayload { input_forms },
        ) {
            return Err(receipt_form_refusal_error(
                map_composition_refusal(refusal, input_forms),
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }
        let (
            EnvelopeUnwrapPlanParams::RecipientDelivery(plan),
            EnvelopeUnwrapInput::RecipientDelivery(rec_input),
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
        let op = EnvelopeOperation::Unwrap;
        let _digest_view = rec_input
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: self.declaration.parameter_set_digest_form(),
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::ParameterSetDigest,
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
        let suite_view = pk_view
            .suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: self.declaration.compatibility_suite_id_form(),
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::RecipientPublicKey,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let EnvelopeSecretKeyView::ElGamalBls12_381Recipient(sk_view) = rec_input
            .recipient_secret_key
            .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                accepted_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::RecipientSecretKey,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?
        else {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientSecretKey,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let expected_env_form = bls12_381_envelope_form(plan.credential_form).ok_or_else(|| {
            member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::WrappedEnvelope,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            )
        })?;
        let env_view_enum = rec_input
            .wrapped_envelope
            .decode_receipt(EnvelopeProductReceiptParams {
                accepted_form: expected_env_form,
            })
            .map_err(|_| {
                member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::WrappedEnvelope,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let env_view = match env_view_enum {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
            | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => v,
            EnvelopeView::C12MpCat5AssetMlwe(_)
            | EnvelopeView::C12MpCat3AssetMlwe(_)
            | EnvelopeView::BonehBoyenBn254AssetElGamal(_)
            | EnvelopeView::BonehBoyenBn254EntitlementElGamal(_)
            | EnvelopeView::AlternativeDDualEntitlement(_)
            | EnvelopeView::MlKem1024PairwiseSecretSync(_)
            | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => {
                return Err(member_refusal_error(
                    op,
                    ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                        slot: EnvelopeInputSlot::WrappedEnvelope,
                    },
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                ));
            }
        };

        let computed_recipient_pk_digest = compute_public_key_digest(
            &self.hashing_deps,
            payload.idempotency_key,
            &suite_view.bytes,
            &pk_view.pk1_g1,
            &pk_view.pk2_g2,
        )
        .map_err(|cause| {
            member_cause_error(op, cause, EnvelopeUnconsumedSingleUseInputs::empty())
        })?;
        if sk_view.suite_id != pk_view.suite_id
            || env_view.recipient_public_key_digest != computed_recipient_pk_digest
        {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::KeyPairMismatch,
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }
        if env_view.parameter_set_digest != rec_input.parameter_set_digest {
            return Err(member_refusal_error(
                op,
                ElgamalBls12_381RefusalDetail::MalformedCiphertext,
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }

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
        let sk_material = self
            .capability
            .decode_secret_key_product(
                DecodeSecretKeyProductParams {
                    expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                },
                DecodeSecretKeyProductPayload {
                    secret_key_product: &rec_input.recipient_secret_key,
                    expected_public_key: Some(&pk_material),
                },
            )
            .map_err(|err| {
                member_refusal_error(
                    op,
                    map_decode_secret_key_error(&err),
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let ct_material = self
            .capability
            .decode_envelope_product(
                DecodeEnvelopeProductParams {
                    envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                    expected_credential_form: plan.credential_form,
                },
                DecodeEnvelopeProductPayload {
                    envelope_product: &rec_input.wrapped_envelope,
                },
            )
            .map_err(|err| {
                member_refusal_error(
                    op,
                    map_decode_envelope_error(&err),
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        let recovered_credential = self
            .capability
            .unwrap_envelope_material(
                UnwrapEnvelopeMaterialParams {
                    envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                    credential_form: plan.credential_form,
                },
                UnwrapEnvelopeMaterialPayload {
                    recipient_secret_key: &sk_material,
                    ciphertext: &ct_material,
                },
            )
            .map_err(|err| {
                member_refusal_error(
                    op,
                    map_unwrap_material_error(&err),
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        drop(sk_material);

        let decrypted_credential = encode_unwrapped_credential(
            plan.credential_form,
            rec_input.parameter_set_digest,
            recovered_credential.point_a_g1_secret,
            recovered_credential.point_b_g2_secret,
        )
        .map_err(|err| Box::new(err.into_envelope_error()))?;

        Ok(EnvelopeUnwrapOutput::RecipientDelivery(
            RecipientUnwrapOutput {
                decrypted_credential,
            },
        ))
    }
}
