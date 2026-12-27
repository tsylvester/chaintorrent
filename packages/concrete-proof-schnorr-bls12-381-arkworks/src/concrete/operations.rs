//! Async `prove_mint` and `verify` execution logic for [`super::SchnorrBls12_381ArkworksConcrete`].

use pairing_protocol_capability::elgamal_envelope::SecretScalarMaterialInput;
use pairing_protocol_capability::schnorr_prover::{
    DecodeMintStatementProductParams, DecodeMintStatementProductPayload, ISchnorrProverCapability,
    ProveClassicalMintParams, ProveClassicalMintPayload, ResolveVerificationAnchorParams,
    ResolveVerificationAnchorPayload, SchnorrMintNonceSeeds,
};
use pairing_protocol_capability::schnorr_verifier::{
    ISchnorrVerifierCapability, SchnorrExpectedContractState, VerifyDeliveryProductsParams,
    VerifyDeliveryProductsPayload,
};
use proof_port::acceptance::{
    DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload,
    accept_delivery_proof_forms,
};
use proof_port::declaration::{DeliveryProofInputSlot, DeliveryProofOperationKind};
use proof_port::error::DeliveryProofUnconsumedInputs;
use proof_port::port::{
    ProveMintOutput, ProveMintParams, ProveMintPayload, ProveMintPortFuture,
    VerifiedDeliveryBinding, VerifyDeliveryOutput, VerifyDeliveryParams, VerifyDeliveryPayload,
    VerifyDeliveryPortFuture,
};
use protocol_products::credential_forms::ParameterSetProductReceiptParams;
use protocol_products::delivery_statements::{DeliveryStatementReceiptParams, VerifierForm};

use crate::error::{
    SchnorrBls12_381ArkworksArithmeticStage, SchnorrBls12_381ArkworksError,
    SchnorrBls12_381ArkworksSlotRefusalKind,
};

use super::classify::{
    classify_composition_refusal, classify_prover_error, classify_verifier_error, lift_failure,
    unconsumed_prove_inputs,
};
use super::context_and_entropy::{draw_masking_nonces, extract_statement_meta};
use super::interface::{MINT_NONCE_LABELS, SchnorrBls12_381ArkworksConcrete};

impl SchnorrBls12_381ArkworksConcrete {
    pub(super) fn execute_prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        Box::pin(async move {
            let op = DeliveryProofOperationKind::ProveMint;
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
            let param_set_form = accepted.slot_profile().parameter_set_form;
            let stmt_form = accepted.statement_form();

            if input
                .parameter_set
                .decode_receipt(ParameterSetProductReceiptParams {
                    accepted_form: param_set_form,
                })
                .is_err()
            {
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
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        classify_prover_error(op, DeliveryProofInputSlot::ParameterSet, &err),
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
            };

            if let Err(err) = prover.decode_mint_statement_product(
                DecodeMintStatementProductParams {
                    expected_context: Some(meta.context),
                },
                DecodeMintStatementProductPayload {
                    anchor: &anchor,
                    statement_product: &input.statement,
                },
            ) {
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
                MINT_NONCE_LABELS,
                op,
            )
            .await
            {
                Ok(views) => views,
                Err(err) => {
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        err,
                        unconsumed_prove_inputs(Some(input.witness), Some(input.wrap_coins)),
                    ));
                }
            };

            let [n0, n1, n2, n3]: [_; 4] = match draw_views.try_into() {
                Ok(arr) => arr,
                Err(_) => {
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

            let prove_outcome = prover.prove_classical_mint(
                ProveClassicalMintParams,
                ProveClassicalMintPayload {
                    context: meta.context,
                    parameter_set_product: &input.parameter_set,
                    statement_product: &input.statement,
                    reissue_witness_product: input.witness,
                    wrap_coins_product: input.wrap_coins,
                    nonces: SchnorrMintNonceSeeds {
                        nonce_alpha_seed: SecretScalarMaterialInput::WideSecret(&n0.random_bytes),
                        nonce_r_seed: SecretScalarMaterialInput::WideSecret(&n1.random_bytes),
                        nonce_rho_seed: SecretScalarMaterialInput::WideSecret(&n2.random_bytes),
                        nonce_sigma_seed: SecretScalarMaterialInput::WideSecret(&n3.random_bytes),
                    },
                },
            );
            drop((n0, n1, n2, n3));

            match prove_outcome {
                Ok(out) => Ok(ProveMintOutput {
                    proof: out.proof_product,
                    statement_form: accepted.statement_form(),
                    credential_form: accepted.credential_form(),
                    witness_commit_receipt: out.reissue_witness_commit_receipt,
                    wrap_coins_commit_receipt: out.wrap_coins_commit_receipt,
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

    pub(super) fn execute_verify<'a>(
        &'a self,
        params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        Box::pin(async move {
            let op = DeliveryProofOperationKind::Verify;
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
                    DeliveryProofUnconsumedInputs::none(),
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
                        DeliveryProofUnconsumedInputs::none(),
                    ));
                }
            };

            let input = payload.input;
            let param_set_form = accepted.slot_profile().parameter_set_form;
            let stmt_form = accepted.statement_form();

            if input
                .parameter_set
                .decode_receipt(ParameterSetProductReceiptParams {
                    accepted_form: param_set_form,
                })
                .is_err()
            {
                return Err(lift_failure(
                    op,
                    purpose,
                    vf,
                    SchnorrBls12_381ArkworksError::SlotEncoding {
                        operation: op,
                        slot: DeliveryProofInputSlot::ParameterSet,
                        reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
                    },
                    DeliveryProofUnconsumedInputs::none(),
                ));
            }

            let stmt_view = match input
                .statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: stmt_form,
                }) {
                Ok(view) => view,
                Err(_) => {
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        SchnorrBls12_381ArkworksError::SlotEncoding {
                            operation: op,
                            slot: DeliveryProofInputSlot::DeliveryStatement,
                            reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
                        },
                        DeliveryProofUnconsumedInputs::none(),
                    ));
                }
            };

            let meta = match extract_statement_meta(op, &stmt_view) {
                Ok(m) => m,
                Err(err) => {
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        err,
                        DeliveryProofUnconsumedInputs::none(),
                    ));
                }
            };

            let anchor = match self.verifier.prover().resolve_verification_anchor(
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
                    return Err(lift_failure(
                        op,
                        purpose,
                        vf,
                        classify_prover_error(op, DeliveryProofInputSlot::ParameterSet, &err),
                        DeliveryProofUnconsumedInputs::none(),
                    ));
                }
            };

            if let Err(verify_err) = self.verifier.verify_delivery_products(
                VerifyDeliveryProductsParams,
                VerifyDeliveryProductsPayload {
                    anchor: &anchor,
                    statement_product: &input.statement,
                    proof_product: &input.proof,
                    expected_contract_state: SchnorrExpectedContractState {
                        expected_context: Some(meta.context),
                        expected_author_public_key: None,
                        expected_recipient_public_key: None,
                        expected_previous_envelope: None,
                        expected_new_envelope: None,
                    },
                },
            ) {
                return Err(lift_failure(
                    op,
                    purpose,
                    vf,
                    classify_verifier_error(&verify_err),
                    DeliveryProofUnconsumedInputs::none(),
                ));
            }

            Ok(VerifyDeliveryOutput {
                statement_form: accepted.statement_form(),
                proof_form: input.proof.form_descriptor(),
                binding: Box::new(VerifiedDeliveryBinding::from_statement_view(stmt_view)),
            })
        })
    }
}
