//! Async `prove_transfer` execution logic for [`super::SchnorrBls12_381ArkworksConcrete`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use pairing_protocol_capability::elgamal_envelope::SecretScalarMaterialInput;
use pairing_protocol_capability::schnorr_prover::{
    DecodeTransferStatementProductParams, DecodeTransferStatementProductPayload,
    ISchnorrProverCapability, ProveClassicalTransferParams, ProveClassicalTransferPayload,
    ProveTransferFromBorrowedProductsParams, ProveTransferFromBorrowedProductsPayload,
    ResolveVerificationAnchorParams, ResolveVerificationAnchorPayload, SchnorrTransferNonceSeeds,
};
use proof_port::acceptance::{
    DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload,
    accept_delivery_proof_forms,
};
use proof_port::declaration::{DeliveryProofInputSlot, DeliveryProofOperationKind};
use proof_port::port::{
    ProveTransferOutput, ProveTransferParams, ProveTransferPayload, ProveTransferPortFuture,
};
use protocol_products::credential_forms::ParameterSetProductReceiptParams;
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParams, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementReceiptParams,
    SchnorrG2DirectTransferProofView, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::error::{
    SchnorrBls12_381ArkworksArithmeticStage, SchnorrBls12_381ArkworksError,
    SchnorrBls12_381ArkworksSlotRefusalKind,
};

use super::classify::{
    classify_composition_refusal, classify_prover_error, lift_failure, unconsumed_prove_inputs,
};
use super::context_and_entropy::{draw_masking_nonces, extract_statement_meta};
use super::interface::{SchnorrBls12_381ArkworksConcrete, TRANSFER_NONCE_LABELS};

impl SchnorrBls12_381ArkworksConcrete {
    pub(super) fn execute_prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        Box::pin(async move {
            let op = DeliveryProofOperationKind::ProveTransfer;
            let purpose = params.plan_params.purpose;
            let vf = params.plan_params.verifier_form;

            if !params.matches_expected_operation() {
                return Err(lift_failure(
                    op,
                    purpose,
                    vf,
                    SchnorrBls12_381ArkworksError::SlotEncoding {
                        operation: op,
                        slot: DeliveryProofInputSlot::DeliveryStatement,
                        reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
                    },
                    payload.into_unconsumed_inputs(),
                ));
            }
            let accepted = match accept_delivery_proof_forms(
                &DeliveryProofAcceptanceDeps,
                DeliveryProofAcceptanceParams {
                    declaration: self.declaration.member_declaration().clone(),
                    plan_params: params.plan_params,
                },
                DeliveryProofAcceptancePayload {
                    input_forms: payload.input_form_set(),
                    companion_forms: None,
                },
            ) {
                Ok(forms) => forms,
                Err(refusal) => {
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        classify_composition_refusal(op, refusal),
                        payload.into_unconsumed_inputs(),
                    ));
                }
            };

            let base_key = payload.context.idempotency_key;
            let input = payload.input;
            let Some(author_sk) = input.author_envelope_secret_key else {
                return Err(lift_failure(
                    op,
                    purpose,
                    vf,
                    SchnorrBls12_381ArkworksError::SlotEncoding {
                        operation: op,
                        slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                        reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
                    },
                    unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                ));
            };

            let param_set_form = accepted.slot_profile().parameter_set_form;
            let stmt_form = accepted.statement_form();

            if input
                .parameter_set
                .decode_receipt(ParameterSetProductReceiptParams {
                    accepted_form: param_set_form,
                })
                .is_err()
            {
                drop(author_sk);
                return Err(lift_failure(
                    op,
                    purpose,
                    vf,
                    SchnorrBls12_381ArkworksError::SlotEncoding {
                        operation: op,
                        slot: DeliveryProofInputSlot::ParameterSet,
                        reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
                    },
                    unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                ));
            }

            let stmt_view = match input
                .statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: stmt_form,
                }) {
                Ok(view) => view,
                Err(_) => {
                    drop(author_sk);
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        SchnorrBls12_381ArkworksError::SlotEncoding {
                            operation: op,
                            slot: DeliveryProofInputSlot::DeliveryStatement,
                            reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
                        },
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
            };

            let meta = match extract_statement_meta(op, &stmt_view) {
                Ok(m) => m,
                Err(err) => {
                    drop(author_sk);
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        err,
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
            };

            let prover = self.verifier.prover();
            let anchor = match prover.resolve_verification_anchor(
                ResolveVerificationAnchorParams {
                    verifier_form: VerifierForm::SchnorrG2Direct,
                    identity_scope: meta.identity_scope,
                },
                ResolveVerificationAnchorPayload {
                    parameter_set_product: &input.parameter_set,
                    asset_root_bytes: meta.asset_root_bytes,
                    target_entitlement_bytes: meta.target_entitlement_bytes.as_deref(),
                },
            ) {
                Ok(a) => a,
                Err(err) => {
                    drop(author_sk);
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        classify_prover_error(op, DeliveryProofInputSlot::ParameterSet, &err),
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
            };

            if let Err(err) = prover.decode_transfer_statement_product(
                DecodeTransferStatementProductParams {
                    expected_context: Some(meta.context),
                },
                DecodeTransferStatementProductPayload {
                    anchor: &anchor,
                    statement_product: &input.statement,
                },
            ) {
                drop(author_sk);
                return Err(lift_failure(
                    op,
                    purpose,
                    vf,
                    classify_prover_error(op, DeliveryProofInputSlot::DeliveryStatement, &err),
                    unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                ));
            }

            let draw_views = match draw_masking_nonces(
                &self.deps.entropy_call_deps,
                base_key,
                TRANSFER_NONCE_LABELS,
                op,
            )
            .await
            {
                Ok(views) => views,
                Err(err) => {
                    drop(author_sk);
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        err,
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
            };

            let [n0, n1, n2, n3, n4]: [_; 5] = match draw_views.try_into() {
                Ok(arr) => arr,
                Err(_) => {
                    drop(author_sk);
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        SchnorrBls12_381ArkworksError::ProvingArithmetic {
                            operation: op,
                            stage: SchnorrBls12_381ArkworksArithmeticStage::MaskingScalarSampling,
                        },
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
            };

            let nonces = SchnorrTransferNonceSeeds {
                nonce_x_s_seed: SecretScalarMaterialInput::WideSecret(&n0.random_bytes),
                nonce_y_s_seed: SecretScalarMaterialInput::WideSecret(&n1.random_bytes),
                nonce_s_seed: SecretScalarMaterialInput::WideSecret(&n2.random_bytes),
                nonce_rho_seed: SecretScalarMaterialInput::WideSecret(&n3.random_bytes),
                nonce_sigma_seed: SecretScalarMaterialInput::WideSecret(&n4.random_bytes),
            };

            if purpose == DeliveryPurpose::Grant {
                if input.witness.admit_holder_assisted_grant().is_err()
                    || input.wrap_coins.admit_holder_assisted_grant().is_err()
                {
                    drop((author_sk, n0, n1, n2, n3, n4));
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        SchnorrBls12_381ArkworksError::SlotEncoding {
                            operation: op,
                            slot: DeliveryProofInputSlot::SingleUseWitness,
                            reason:
                                SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
                        },
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
                let mat = match prover.prove_transfer_from_borrowed_products(
                    ProveTransferFromBorrowedProductsParams,
                    ProveTransferFromBorrowedProductsPayload {
                        context: meta.context,
                        parameter_set_product: &input.parameter_set,
                        statement_product: &input.statement,
                        author_secret_key_product: &author_sk,
                        reissue_witness_product: &input.witness,
                        wrap_coins_product: &input.wrap_coins,
                        nonces,
                    },
                ) {
                    Ok(m) => m,
                    Err(err) => {
                        drop((author_sk, n0, n1, n2, n3, n4));
                        return Err(lift_failure(
                            op,
                            purpose,
                            vf,
                            classify_prover_error(
                                op,
                                DeliveryProofInputSlot::SingleUseWitness,
                                &err,
                            ),
                            unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                        ));
                    }
                };
                drop((author_sk, n0, n1, n2, n3, n4));
                let proof = match DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
                    view: DeliveryProofView::SchnorrG2DirectTransfer(
                        SchnorrG2DirectTransferProofView {
                            purpose: mat.purpose,
                            schnorr_scalars: mat.scalars_be_bytes,
                        },
                    ),
                }) {
                    Ok(p) => p,
                    Err(_) => {
                        return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        SchnorrBls12_381ArkworksError::ProvingArithmetic {
                            operation: op,
                            stage:
                                SchnorrBls12_381ArkworksArithmeticStage::CanonicalProofSerialization,
                        },
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                    }
                };
                let witness_commit_receipt = match input.witness.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                }) {
                    Ok(r) => r,
                    Err(commit_err) => {
                        return Err(lift_failure(
                            op,
                            purpose,
                            vf,
                            SchnorrBls12_381ArkworksError::SlotEncoding {
                                operation: op,
                                slot: DeliveryProofInputSlot::SingleUseWitness,
                                reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
                            },
                            unconsumed_prove_inputs(
                                Some(commit_err.into_unconsumed()),
                                Some(input.wrap_coins),
                            ),
                        ));
                    }
                };
                let wrap_coins_commit_receipt =
                    match input.wrap_coins.commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    }) {
                        Ok(r) => r,
                        Err(commit_err) => {
                            return Err(lift_failure(
                                op,
                                purpose,
                                vf,
                                SchnorrBls12_381ArkworksError::SlotEncoding {
                                    operation: op,
                                    slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                                    reason:
                                        SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
                                },
                                unconsumed_prove_inputs(None, Some(commit_err.into_unconsumed())),
                            ));
                        }
                    };
                return Ok(ProveTransferOutput {
                    proof,
                    statement_form: accepted.statement_form(),
                    credential_form: accepted.credential_form(),
                    witness_commit_receipt,
                    wrap_coins_commit_receipt,
                    used_author_envelope_secret_key: Some(
                        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                });
            }

            let prove_outcome = prover.prove_classical_transfer(
                ProveClassicalTransferParams,
                ProveClassicalTransferPayload {
                    context: meta.context,
                    parameter_set_product: &input.parameter_set,
                    statement_product: &input.statement,
                    author_secret_key_product: &author_sk,
                    reissue_witness_product: input.witness,
                    wrap_coins_product: input.wrap_coins,
                    nonces,
                },
            );
            drop((author_sk, n0, n1, n2, n3, n4));

            match prove_outcome {
                Ok(out) => Ok(ProveTransferOutput {
                    proof: out.proof_product,
                    statement_form: accepted.statement_form(),
                    credential_form: accepted.credential_form(),
                    witness_commit_receipt: out.reissue_witness_commit_receipt,
                    wrap_coins_commit_receipt: out.wrap_coins_commit_receipt,
                    used_author_envelope_secret_key: Some(
                        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                }),
                Err(prove_err) => {
                    let err = classify_prover_error(
                        op,
                        DeliveryProofInputSlot::SingleUseWitness,
                        prove_err.reason(),
                    );
                    let recovered = prove_err.into_unconsumed_inputs();
                    let unconsumed = unconsumed_prove_inputs(
                        recovered.unconsumed_reissue_witness,
                        Some(recovered.unconsumed_wrap_coins),
                    );
                    Err(lift_failure(op, purpose, vf, err, unconsumed))
                }
            }
        })
    }
}
