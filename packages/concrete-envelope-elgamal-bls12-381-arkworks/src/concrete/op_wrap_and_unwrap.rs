//! Private `IEnvelopePort::wrap` execution logic preserving move-only `WrapCoinsProduct` recovery across every pre-effect refusal for [`super::ElgamalBls12_381ArkworksConcrete`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use envelope_port::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use envelope_port::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeInputSlot,
    EnvelopeOperation, EnvelopeOutputSlot, EnvelopeStagePlanParams, PairwiseWrapInputForms,
    RecipientWrapInputForms,
};
use envelope_port::error::{EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapOutput, EnvelopeWrapParams,
    EnvelopeWrapPayload, EnvelopeWrapPlanParams, RecipientWrapInput, RecipientWrapOutput,
};
use pairing_protocol_capability::elgamal_envelope::{
    DecodeCredentialMaterialParams, DecodeCredentialMaterialPayload, DecodePublicKeyProductParams,
    DecodePublicKeyProductPayload, DecodeWrapCoinsProductParams, DecodeWrapCoinsProductPayload,
    ElGamalCredentialSource, ElGamalEnvelopeError, IElGamalEnvelopeCapability,
    SecretScalarMaterialInput, WrapCredentialMaterialParams, WrapCredentialMaterialPayload,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, CredentialForm,
    CredentialProductFormDescriptor, CredentialProductReceiptParams, CredentialView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdReceiptParams, ParameterSetDigest,
    ParameterSetDigestReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381EnvelopeView, EnvelopeAlgebraIdentifier, EnvelopeProduct,
    EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
    EnvelopeView, WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductReceiptParams,
    WrapCoinsView,
};

use crate::error::ElgamalBls12_381RefusalDetail;

use super::acceptance_map::{
    map_composition_refusal, member_cause_error, member_refusal_error, receipt_form_refusal_error,
};
use super::inner_ports::compute_public_key_digest;
use super::interface::{
    CommitWrapCoinsReturn, ElgamalBls12_381ArkworksConcrete, EncodeWrappedEnvelopeReturn,
    EncodedWrappedEnvelopeWithCoins, InternalWrapReturn,
};
use super::op_verify_pop::map_decode_pk_error;

pub(super) struct EncodeWrappedEnvelopeInput<'a> {
    pub(super) credential_form: CredentialForm,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) recipient_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) c1_slice: &'a [u8],
    pub(super) c2_slice: &'a [u8],
    pub(super) d1_slice: &'a [u8],
    pub(super) d2_slice: &'a [u8],
}

pub(super) const fn map_decode_credential_error(
    error: &ElGamalEnvelopeError,
) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::IdentityCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::CredentialPayload,
            }
        }
        ElGamalEnvelopeError::CredentialForms(_) => {
            ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                slot: EnvelopeInputSlot::CredentialPayload,
            }
        }
        ElGamalEnvelopeError::SecretWrapper(_)
        | ElGamalEnvelopeError::SingleUseWrapper(_)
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
        | ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { .. }
        | ElGamalEnvelopeError::IdentityRecoveredCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::MalformedGroupElement {
                slot: EnvelopeInputSlot::CredentialPayload,
            }
        }
    }
}

const fn map_wrap_material_error(error: &ElGamalEnvelopeError) -> ElgamalBls12_381RefusalDetail {
    match error {
        ElGamalEnvelopeError::DuplicateWrapCoinScalars => {
            ElgamalBls12_381RefusalDetail::DegenerateWrapCoins
        }
        ElGamalEnvelopeError::IdentityPublicKeyElement { .. } => {
            ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            }
        }
        ElGamalEnvelopeError::IdentityCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::IdentityGroupElement {
                slot: EnvelopeInputSlot::CredentialPayload,
            }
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
        | ElGamalEnvelopeError::IdentityPopCommitmentElement { .. }
        | ElGamalEnvelopeError::ZeroPopContextComponent { .. }
        | ElGamalEnvelopeError::ZeroPopSignerSchemeId
        | ElGamalEnvelopeError::PopTranscriptLengthOverflow { .. }
        | ElGamalEnvelopeError::SecretKeyPublicKeyMismatch { .. }
        | ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop
        | ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop
        | ElGamalEnvelopeError::ZeroSchnorrPopResponse { .. }
        | ElGamalEnvelopeError::SchnorrPopVerificationFailed { .. }
        | ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { .. }
        | ElGamalEnvelopeError::IdentityRecoveredCredentialElement { .. } => {
            ElgamalBls12_381RefusalDetail::TrivialTargetElement
        }
    }
}

pub(super) fn encode_wrapped_envelope(
    input: EncodeWrappedEnvelopeInput<'_>,
    wrap_coins: WrapCoinsProduct,
) -> EncodeWrappedEnvelopeReturn {
    let fail = |coins: WrapCoinsProduct| {
        member_refusal_error(
            EnvelopeOperation::Wrap,
            ElgamalBls12_381RefusalDetail::OutputProductEncode {
                slot: EnvelopeOutputSlot::WrappedEnvelope,
            },
            EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(coins),
        )
    };
    let Ok(c1_g1): Result<[u8; BLS12_381_EIP2537_G1_BYTES], _> = input.c1_slice.try_into() else {
        return Err(fail(wrap_coins));
    };
    let Ok(c2_g1): Result<[u8; BLS12_381_EIP2537_G1_BYTES], _> = input.c2_slice.try_into() else {
        return Err(fail(wrap_coins));
    };
    let Ok(d1_g2): Result<[u8; BLS12_381_EIP2537_G2_BYTES], _> = input.d1_slice.try_into() else {
        return Err(fail(wrap_coins));
    };
    let Ok(d2_g2): Result<[u8; BLS12_381_EIP2537_G2_BYTES], _> = input.d2_slice.try_into() else {
        return Err(fail(wrap_coins));
    };
    let inner = ElGamalBls12_381EnvelopeView {
        credential_form: input.credential_form,
        parameter_set_digest: input.parameter_set_digest,
        recipient_public_key_digest: input.recipient_public_key_digest,
        c1_g1,
        c2_g1,
        d1_g2,
        d2_g2,
    };
    let (form_descriptor, view) = match input.credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => (
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner),
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => (
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner),
        ),
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement => return Err(fail(wrap_coins)),
    };
    match EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor,
        view,
    }) {
        Ok(wrapped_envelope) => Ok(EncodedWrappedEnvelopeWithCoins {
            wrapped_envelope,
            wrap_coins,
        }),
        Err(_) => Err(fail(wrap_coins)),
    }
}

pub(super) fn commit_wrap_coins(
    wrap_coins: WrapCoinsProduct,
    commit_mode: SingleUseCommitMode,
) -> CommitWrapCoinsReturn {
    wrap_coins
        .commit(SingleUseCommitParams { mode: commit_mode })
        .map_err(|commit_err| {
            member_refusal_error(
                EnvelopeOperation::Wrap,
                ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
                EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(commit_err.into_unconsumed()),
            )
        })
}

const fn wrap_plan_to_stage(plan: EnvelopeWrapPlanParams) -> EnvelopeStagePlanParams {
    match plan {
        EnvelopeWrapPlanParams::RecipientDelivery(p) => EnvelopeStagePlanParams::RecipientWrap(p),
        EnvelopeWrapPlanParams::PairwiseDevicePairing(p) => {
            EnvelopeStagePlanParams::PairwiseWrap(p)
        }
    }
}

fn wrap_input_forms(input: &EnvelopeWrapInput) -> EnvelopeInputForms {
    match input {
        EnvelopeWrapInput::RecipientDelivery(rec) => {
            EnvelopeInputForms::RecipientWrap(RecipientWrapInputForms {
                recipient_public_key_form: rec.recipient_public_key.form_descriptor(),
                parameter_set_digest_form: rec.parameter_set_digest.form_descriptor(),
                credential_payload_form: rec.credential_payload.form_descriptor(),
                wrap_coins_form: rec.wrap_coins.form_descriptor(),
            })
        }
        EnvelopeWrapInput::PairwiseDevicePairing(pw) => {
            EnvelopeInputForms::PairwiseWrap(PairwiseWrapInputForms {
                recipient_public_key_form: pw.recipient_public_key.form_descriptor(),
                root_pq_anchor_form: pw.root_pq_anchor.form_descriptor(),
                reader_pq_anchor_form: pw.reader_pq_anchor.form_descriptor(),
                pairwise_secrets_form: pw.pairwise_secrets_payload.form_descriptor(),
                wrap_coins_form: pw.wrap_coins.form_descriptor(),
            })
        }
    }
}

fn extract_wrap_coins(input: EnvelopeWrapInput) -> WrapCoinsProduct {
    match input {
        EnvelopeWrapInput::RecipientDelivery(rec) => rec.wrap_coins,
        EnvelopeWrapInput::PairwiseDevicePairing(pw) => pw.wrap_coins,
    }
}

const fn bls12_381_wrap_coins_form(
    credential_form: CredentialForm,
) -> Option<WrapCoinsFormDescriptor> {
    match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal)
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal)
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement => None,
    }
}

impl ElgamalBls12_381ArkworksConcrete {
    pub(super) async fn execute_wrap(
        &self,
        params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> InternalWrapReturn {
        let EnvelopeWrapInvocation::Fresh(boxed_input) = payload.invocation else {
            return Err(receipt_form_refusal_error(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Wrap,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        };
        let input = *boxed_input;
        let input_forms = wrap_input_forms(&input);
        if let Err(refusal) = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.member_declaration().clone(),
                plan_params: wrap_plan_to_stage(params.plan_params),
            },
            EnvelopeAcceptancePayload { input_forms },
        ) {
            let coins = extract_wrap_coins(input);
            return Err(receipt_form_refusal_error(
                map_composition_refusal(refusal, input_forms),
                EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(coins),
            ));
        }
        let (
            plan,
            RecipientWrapInput {
                recipient_public_key,
                parameter_set_digest,
                credential_payload,
                wrap_coins,
            },
        ) = match (params.plan_params, input) {
            (
                EnvelopeWrapPlanParams::RecipientDelivery(plan),
                EnvelopeWrapInput::RecipientDelivery(rec_input),
            ) => (plan, rec_input),
            (
                EnvelopeWrapPlanParams::RecipientDelivery(_)
                | EnvelopeWrapPlanParams::PairwiseDevicePairing(_),
                other_input,
            ) => {
                let coins = extract_wrap_coins(other_input);
                return Err(receipt_form_refusal_error(
                    EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                        member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                        expected_role: EnvelopeChannelRole::RecipientDelivery,
                        received_role: EnvelopeChannelRole::PairwiseDevicePairing,
                    },
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(coins),
                ));
            }
        };
        let op = EnvelopeOperation::Wrap;
        let fail_refusal = |detail: ElgamalBls12_381RefusalDetail, coins: WrapCoinsProduct| {
            member_refusal_error(
                op,
                detail,
                EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(coins),
            )
        };

        if parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: self.declaration.parameter_set_digest_form(),
            })
            .is_err()
        {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::ParameterSetDigest,
                },
                wrap_coins,
            ));
        }
        let Ok(EnvelopePublicKeyView::ElGamalBls12_381Recipient(pk_view)) = recipient_public_key
            .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                accepted_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            })
        else {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientPublicKey,
                },
                wrap_coins,
            ));
        };
        let Ok(suite_view) = pk_view
            .suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: self.declaration.compatibility_suite_id_form(),
            })
        else {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientPublicKey,
                },
                wrap_coins,
            ));
        };
        let expected_cred_form =
            CredentialProductFormDescriptor::from_credential_form(plan.credential_form);
        let Ok(cred_view) = credential_payload.decode_receipt(CredentialProductReceiptParams {
            accepted_form: expected_cred_form,
        }) else {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::CredentialPayload,
                },
                wrap_coins,
            ));
        };
        let cred_digest_matches = match cred_view {
            CredentialView::BonehBoyenBls12_381Asset(v)
            | CredentialView::BonehBoyenBls12_381Entitlement(v) => {
                v.parameter_set_digest == parameter_set_digest
            }
            CredentialView::C12MpCat5Asset(_)
            | CredentialView::C12MpCat3Asset(_)
            | CredentialView::BonehBoyenBn254Asset(_)
            | CredentialView::BonehBoyenBn254Entitlement(_)
            | CredentialView::AlternativeDDualEntitlement(_) => false,
        };
        if !cred_digest_matches {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::CredentialPayload,
                },
                wrap_coins,
            ));
        }
        let Some(expected_coins_form) = bls12_381_wrap_coins_form(plan.credential_form) else {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::WrapCoins,
                },
                wrap_coins,
            ));
        };
        let Ok(coins_view) = wrap_coins.decode_receipt(WrapCoinsProductReceiptParams {
            accepted_form: expected_coins_form,
        }) else {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::WrapCoins,
                },
                wrap_coins,
            ));
        };
        let coins_digest_matches = match coins_view {
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(v)
            | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(v) => {
                v.parameter_set_digest == parameter_set_digest
            }
            WrapCoinsView::C12MpCat5AssetMlwe(_)
            | WrapCoinsView::C12MpCat3AssetMlwe(_)
            | WrapCoinsView::BonehBoyenBn254AssetElGamal(_)
            | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(_)
            | WrapCoinsView::AlternativeDDualEntitlement(_)
            | WrapCoinsView::MlKem1024PairwiseSecretSync(_)
            | WrapCoinsView::MlKem1024P384PairwiseSecretSync(_) => false,
        };
        if !coins_digest_matches {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::WrapCoins,
                },
                wrap_coins,
            ));
        }

        let pk_material = match self.capability.decode_public_key_product(
            DecodePublicKeyProductParams {
                expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            },
            DecodePublicKeyProductPayload {
                public_key_product: &recipient_public_key,
            },
        ) {
            Ok(mat) => mat,
            Err(err) => return Err(fail_refusal(map_decode_pk_error(&err), wrap_coins)),
        };
        let cred_material = match self.capability.decode_credential_material(
            DecodeCredentialMaterialParams {
                envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                expected_credential_form: plan.credential_form,
            },
            DecodeCredentialMaterialPayload {
                credential_source: ElGamalCredentialSource::Credential(&credential_payload),
            },
        ) {
            Ok(mat) => mat,
            Err(err) => return Err(fail_refusal(map_decode_credential_error(&err), wrap_coins)),
        };
        let coins_material = match self.capability.decode_wrap_coins_product(
            DecodeWrapCoinsProductParams {
                envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                expected_credential_form: plan.credential_form,
            },
            DecodeWrapCoinsProductPayload {
                wrap_coins_product: &wrap_coins,
            },
        ) {
            Ok(mat) => mat,
            Err(_) => {
                return Err(fail_refusal(
                    ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
                    wrap_coins,
                ));
            }
        };
        let wrapped_material = match self.capability.wrap_credential_material(
            WrapCredentialMaterialParams {
                envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                credential_form: plan.credential_form,
            },
            WrapCredentialMaterialPayload {
                recipient_public_key: &pk_material,
                credential: &cred_material,
                coin_rho_seed: SecretScalarMaterialInput::CanonicalSecret(
                    &coins_material.coin_rho_secret,
                ),
                coin_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(
                    &coins_material.coin_sigma_secret,
                ),
            },
        ) {
            Ok(mat) => mat,
            Err(err) => return Err(fail_refusal(map_wrap_material_error(&err), wrap_coins)),
        };
        drop(coins_material);

        let recipient_public_key_digest = match compute_public_key_digest(
            &self.hashing_deps,
            payload.idempotency_key,
            &suite_view.bytes,
            &pk_view.pk1_g1,
            &pk_view.pk2_g2,
        ) {
            Ok(digest) => digest,
            Err(cause) => {
                return Err(member_cause_error(
                    op,
                    cause,
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(wrap_coins),
                ));
            }
        };
        if recipient_public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(fail_refusal(
                ElgamalBls12_381RefusalDetail::TrivialTargetElement,
                wrap_coins,
            ));
        }

        let EncodedWrappedEnvelopeWithCoins {
            wrapped_envelope,
            wrap_coins,
        } = encode_wrapped_envelope(
            EncodeWrappedEnvelopeInput {
                credential_form: plan.credential_form,
                parameter_set_digest,
                recipient_public_key_digest,
                c1_slice: &wrapped_material.ciphertext.c1_g1_evm_bytes,
                c2_slice: &wrapped_material.ciphertext.c2_g1_evm_bytes,
                d1_slice: &wrapped_material.ciphertext.d1_g2_evm_bytes,
                d2_slice: &wrapped_material.ciphertext.d2_g2_evm_bytes,
            },
            wrap_coins,
        )?;
        let wrap_coins_commit_receipt = commit_wrap_coins(wrap_coins, plan.commit_mode)?;

        Ok(EnvelopeWrapOutput::RecipientDelivery(RecipientWrapOutput {
            wrapped_envelope,
            wrap_coins_commit_receipt,
        }))
    }
}
