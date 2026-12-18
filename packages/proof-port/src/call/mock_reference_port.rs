//! Concrete-free [`DeliveryProofReferencePort`] implementing [`IDeliveryProofPort`] across [`DeliveryProofReferenceFaultMode::ALL`] without adding mock variants to [`crate::declaration::DeliveryProofIdentifier`].

use protocol_products::delivery_statements::DeliveryProofReceiptParams;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductReceiptParams,
};

use crate::declaration::{DeliveryProofInputSlot, DeliveryProofMemberDeclaration};
use crate::error::DeliveryProofUnconsumedInputs;
use crate::port::{
    IDeliveryProofPort, ProveMintOutput, ProveMintParams, ProveMintPayload, ProveMintPortFuture,
    ProveTransferOutput, ProveTransferParams, ProveTransferPayload, ProveTransferPortFuture,
    VerifiedDeliveryBinding, VerifyDeliveryOutput, VerifyDeliveryParams, VerifyDeliveryPayload,
    VerifyDeliveryPortFuture,
};

use super::interface::{
    DeliveryProofReferenceFaultMode, DeliveryProofReferencePort,
    DeliveryProofReferencePortConstructorParams,
};
use super::mock_reference_helpers::{
    ReferencePrecheckParams, commit_prove_pair, decode_aligned_prove_single_use_slots,
    decode_aligned_public_statement, emit_reference_proof, mismatched_proof_form,
    precheck_and_accept_forms, secret_key_suite_id_of, value_refusal_member_error,
};

impl DeliveryProofReferencePort {
    /// Constructs a [`DeliveryProofReferencePort`] from validated [`DeliveryProofReferencePortConstructorParams`].
    #[must_use]
    pub fn new(params: DeliveryProofReferencePortConstructorParams) -> Self {
        Self {
            declaration: params.declaration,
            fault_mode: params.fault_mode,
        }
    }

    /// Borrows the [`DeliveryProofMemberDeclaration`] enforced by this reference port.
    #[must_use]
    pub const fn declaration(&self) -> &DeliveryProofMemberDeclaration {
        &self.declaration
    }

    /// Returns the configured [`DeliveryProofReferenceFaultMode`].
    #[must_use]
    pub const fn fault_mode(&self) -> DeliveryProofReferenceFaultMode {
        self.fault_mode
    }
}

impl IDeliveryProofPort for DeliveryProofReferencePort {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        let identifier = self.declaration.identifier();
        let fault_mode = self.fault_mode;
        let declaration = self.declaration.clone();
        Box::pin(async move {
            let plan_params = params.plan_params;
            let input_forms = payload.input_form_set();
            let matches_expected_operation = params.matches_expected_operation();
            let mut opt_payload = Some(payload);
            let accepted = precheck_and_accept_forms(
                ReferencePrecheckParams {
                    identifier,
                    declaration,
                    fault_mode,
                    plan_params,
                    matches_expected_operation,
                    operation_mismatch_slot: DeliveryProofInputSlot::SingleUseWitness,
                    input_forms,
                },
                || {
                    opt_payload
                        .take()
                        .map_or_else(DeliveryProofUnconsumedInputs::none, |p| {
                            p.into_unconsumed_inputs()
                        })
                },
            )
            .map_err(|boxed| *boxed)?;
            let Some(payload) = opt_payload else {
                return Err(value_refusal_member_error(
                    identifier,
                    plan_params,
                    3_u32,
                    DeliveryProofUnconsumedInputs::none(),
                ));
            };
            let decoded_ok = (|| {
                let stmt_view = decode_aligned_public_statement(
                    plan_params,
                    &accepted,
                    &payload.input.parameter_set,
                    &payload.input.statement,
                )?;
                decode_aligned_prove_single_use_slots(
                    &accepted,
                    &stmt_view.common().parameter_set_digest,
                    &payload.input.witness,
                    &payload.input.wrap_coins,
                )?;
                Some((stmt_view.purpose(), stmt_view.shared_t3_context_digest()))
            })();
            let Some((purpose, shared_t3)) = decoded_ok else {
                return Err(value_refusal_member_error(
                    identifier,
                    plan_params,
                    4_u32,
                    payload.into_unconsumed_inputs(),
                ));
            };
            let proof = emit_reference_proof(accepted.proof_form(), purpose, shared_t3, fault_mode);
            let receipts = commit_prove_pair(
                identifier,
                plan_params,
                payload.input.witness,
                payload.input.wrap_coins,
            )
            .map_err(|boxed| *boxed)?;
            Ok(ProveMintOutput {
                proof,
                statement_form: accepted.statement_form(),
                credential_form: accepted.credential_form(),
                witness_commit_receipt: receipts.witness_commit_receipt,
                wrap_coins_commit_receipt: receipts.wrap_coins_commit_receipt,
            })
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        let identifier = self.declaration.identifier();
        let fault_mode = self.fault_mode;
        let declaration = self.declaration.clone();
        Box::pin(async move {
            let plan_params = params.plan_params;
            let input_forms = payload.input_form_set();
            let matches_expected_operation = params.matches_expected_operation();
            let mut opt_payload = Some(payload);
            let accepted = precheck_and_accept_forms(
                ReferencePrecheckParams {
                    identifier,
                    declaration,
                    fault_mode,
                    plan_params,
                    matches_expected_operation,
                    operation_mismatch_slot: DeliveryProofInputSlot::SingleUseWitness,
                    input_forms,
                },
                || {
                    opt_payload
                        .take()
                        .map_or_else(DeliveryProofUnconsumedInputs::none, |p| {
                            p.into_unconsumed_inputs()
                        })
                },
            )
            .map_err(|boxed| *boxed)?;
            let Some(payload) = opt_payload else {
                return Err(value_refusal_member_error(
                    identifier,
                    plan_params,
                    3_u32,
                    DeliveryProofUnconsumedInputs::none(),
                ));
            };
            let decoded_ok = (|| {
                let stmt_view = decode_aligned_public_statement(
                    plan_params,
                    &accepted,
                    &payload.input.parameter_set,
                    &payload.input.statement,
                )?;
                decode_aligned_prove_single_use_slots(
                    &accepted,
                    &stmt_view.common().parameter_set_digest,
                    &payload.input.witness,
                    &payload.input.wrap_coins,
                )?;
                match (
                    accepted.slot_profile().author_secret_key_slot,
                    &payload.input.author_envelope_secret_key,
                ) {
                    (None, None) => {}
                    (Some(author_slot), Some(sk)) => {
                        let sk_view = sk
                            .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                                accepted_form: author_slot.secret_key_form,
                            })
                            .ok()?;
                        if secret_key_suite_id_of(&sk_view) != Some(&stmt_view.common().suite_id) {
                            return None;
                        }
                    }
                    (None, Some(_)) | (Some(_), None) => return None,
                }
                Some((stmt_view.purpose(), stmt_view.shared_t3_context_digest()))
            })();
            let Some((purpose, shared_t3)) = decoded_ok else {
                return Err(value_refusal_member_error(
                    identifier,
                    plan_params,
                    4_u32,
                    payload.into_unconsumed_inputs(),
                ));
            };
            let proof = emit_reference_proof(accepted.proof_form(), purpose, shared_t3, fault_mode);
            let expected_author_key = accepted
                .slot_profile()
                .author_secret_key_slot
                .map(|slot| slot.secret_key_form);
            let used_author_envelope_secret_key = match fault_mode {
                DeliveryProofReferenceFaultMode::MismatchedAuthorSecretUsage => {
                    match expected_author_key {
                        None => Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                        Some(_) => None,
                    }
                }
                DeliveryProofReferenceFaultMode::Canonical
                | DeliveryProofReferenceFaultMode::PreEffectMemberFailure
                | DeliveryProofReferenceFaultMode::ValueRefusalMemberFailure
                | DeliveryProofReferenceFaultMode::MismatchedEmittedProofForm => {
                    expected_author_key
                }
            };
            let receipts = commit_prove_pair(
                identifier,
                plan_params,
                payload.input.witness,
                payload.input.wrap_coins,
            )
            .map_err(|boxed| *boxed)?;
            Ok(ProveTransferOutput {
                proof,
                statement_form: accepted.statement_form(),
                credential_form: accepted.credential_form(),
                witness_commit_receipt: receipts.witness_commit_receipt,
                wrap_coins_commit_receipt: receipts.wrap_coins_commit_receipt,
                used_author_envelope_secret_key,
            })
        })
    }

    fn verify<'a>(
        &'a self,
        params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        let identifier = self.declaration.identifier();
        let fault_mode = self.fault_mode;
        let declaration = self.declaration.clone();
        Box::pin(async move {
            let plan_params = params.plan_params;
            let accepted = precheck_and_accept_forms(
                ReferencePrecheckParams {
                    identifier,
                    declaration,
                    fault_mode,
                    plan_params,
                    matches_expected_operation: params.matches_expected_operation(),
                    operation_mismatch_slot: DeliveryProofInputSlot::DeliveryProof,
                    input_forms: payload.input_form_set(),
                },
                DeliveryProofUnconsumedInputs::none,
            )
            .map_err(|boxed| *boxed)?;
            let decoded_stmt = (|| {
                let stmt_view = decode_aligned_public_statement(
                    plan_params,
                    &accepted,
                    &payload.input.parameter_set,
                    &payload.input.statement,
                )?;
                let _proof_view = payload
                    .input
                    .proof
                    .decode_receipt(DeliveryProofReceiptParams {
                        accepted_form: accepted.proof_form(),
                        expected_statement: Some(&payload.input.statement),
                    })
                    .ok()?;
                Some(stmt_view)
            })();
            let Some(stmt_view) = decoded_stmt else {
                return Err(value_refusal_member_error(
                    identifier,
                    plan_params,
                    4_u32,
                    payload.into_unconsumed_inputs(),
                ));
            };
            let proof_form = match fault_mode {
                DeliveryProofReferenceFaultMode::MismatchedEmittedProofForm => {
                    mismatched_proof_form(accepted.proof_form()).proof_form
                }
                DeliveryProofReferenceFaultMode::Canonical
                | DeliveryProofReferenceFaultMode::PreEffectMemberFailure
                | DeliveryProofReferenceFaultMode::ValueRefusalMemberFailure
                | DeliveryProofReferenceFaultMode::MismatchedAuthorSecretUsage => {
                    accepted.proof_form()
                }
            };
            Ok(VerifyDeliveryOutput {
                statement_form: accepted.statement_form(),
                proof_form,
                binding: Box::new(VerifiedDeliveryBinding::from_statement_view(stmt_view)),
            })
        })
    }
}
