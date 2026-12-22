//! [`IClaimVerifierPort`] implementation, receipt-acceptance refusal mapping, outer-edge refusal handling, `RequestVoucher` issuance, `QueryKeys` discovery, and direct `tracing` telemetry for [`ClaimVerifierPortSubstitute`].

use std::fmt::{Display, Formatter};
use std::sync::PoisonError;
use std::time::Instant;

use protocol_products::intent_and_voucher_forms::ClaimVoucherFormDescriptor;
use protocol_products::key_commitment::TlsProfileDescriptorReceiptParams;
use tracing::Instrument;

use crate::acceptance::{
    ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
    ClaimVerifierCompositionRefusal, ClaimVerifierKeyStatusExpectation,
    admit_claim_verifier_composition,
};
use crate::declaration::{
    ClaimVerifierDeclarationSetSlot, ClaimVerifierInputFormDescriptor, ClaimVerifierOutput,
    ClaimVerifierOutputBody, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierSlotRelation, QueriedVerifierKeysOutputForm, VerifierKeyQueryInput,
    VerifierKeyQueryOutput, VerifierKeyQueryOutputConstructorParams, VerifierKeyRecord,
    VerifierKeySet, VerifierKeySetConstructorParams, VerifierKeyStatus,
};
use crate::error::{
    ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};
use crate::port::{
    ClaimVerifierCallFuture, ClaimVerifierPortParams, ClaimVerifierPortReturn, IClaimVerifierPort,
};

use super::interface::{
    ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierPortSubstitute, ClaimVerifierSubstituteError,
    ClaimVerifierSubstituteServiceMode,
};
use super::substitute_request::handle_request_voucher;
use super::substitute_verify::handle_verify_voucher;

struct HexBytes<'a>(&'a [u8]);

impl Display for HexBytes<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for &byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

struct RefusalDetailSummary<'a>(Option<&'a ClaimVerifierRefusalDetail>);

impl Display for RefusalDetailSummary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            None => f.write_str("opaque_member_source"),
            Some(ClaimVerifierRefusalDetail::UnselectedIdentifier) => {
                f.write_str("unselected_identifier")
            }
            Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal { slot }) => {
                write!(f, "receipt_form_refusal:{}", slot.name())
            }
            Some(ClaimVerifierRefusalDetail::SlotRelationRefusal { relation }) => {
                write!(f, "slot_relation_refusal:{}", relation.name())
            }
            Some(ClaimVerifierRefusalDetail::Declaration(_)) => f.write_str("declaration"),
            Some(ClaimVerifierRefusalDetail::VoucherForms(_)) => f.write_str("voucher_forms"),
        }
    }
}

fn elapsed_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

const fn pre_rpc_key_status_expectation(
    input_form: ClaimVerifierInputFormDescriptor,
) -> ClaimVerifierKeyStatusExpectation {
    match input_form {
        ClaimVerifierInputFormDescriptor::KeyQuery(_) => {
            ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery
        }
        ClaimVerifierInputFormDescriptor::VoucherRequest(req) => match req.voucher_form {
            ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }
            }
            ClaimVoucherFormDescriptor::BaseDualSigned => {
                ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Active,
                }
            }
        },
        ClaimVerifierInputFormDescriptor::VoucherVerification(verify) => {
            match verify.voucher_form {
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                    ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                        pq_key_status: VerifierKeyStatus::Active,
                    }
                }
                ClaimVoucherFormDescriptor::BaseDualSigned => {
                    ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                        pq_key_status: VerifierKeyStatus::Active,
                        classical_key_status: VerifierKeyStatus::Active,
                    }
                }
            }
        }
    }
}

const fn map_composition_refusal(
    refusal: &ClaimVerifierCompositionRefusal,
) -> ClaimVerifierRefusalDetail {
    match refusal {
        ClaimVerifierCompositionRefusal::UnsupportedOperation { .. }
        | ClaimVerifierCompositionRefusal::InputOperationMismatch { .. }
        | ClaimVerifierCompositionRefusal::CallDeadlineExceedsDeclarationBound { .. }
        | ClaimVerifierCompositionRefusal::RetryAttemptsExceedDeclarationBound { .. }
        | ClaimVerifierCompositionRefusal::CoveredRecordLimitOutOfBounds { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::Operation,
            }
        }
        ClaimVerifierCompositionRefusal::MissingSlotRelation {
            missing_relation, ..
        } => ClaimVerifierRefusalDetail::SlotRelationRefusal {
            relation: *missing_relation,
        },
        ClaimVerifierCompositionRefusal::SignatureSchemeCollaboratorMismatch { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::SignatureScheme,
            }
        }
        ClaimVerifierCompositionRefusal::UnacceptedCaip2Namespace { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::Caip2Namespace,
            }
        }
        ClaimVerifierCompositionRefusal::UnacceptedPrincipalForm { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::PrincipalForm,
            }
        }
        ClaimVerifierCompositionRefusal::InputNamespaceMismatch { .. }
        | ClaimVerifierCompositionRefusal::InputPrincipalFormMismatch { .. }
        | ClaimVerifierCompositionRefusal::InputVoucherFormMismatch { .. } => {
            ClaimVerifierRefusalDetail::SlotRelationRefusal {
                relation: ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
            }
        }
        ClaimVerifierCompositionRefusal::UnacceptedTlsProfileForm { .. }
        | ClaimVerifierCompositionRefusal::InputTlsProfileFormMismatch { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::TlsProfileForm,
            }
        }
        ClaimVerifierCompositionRefusal::UnacceptedVoucherForm { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::VoucherForm,
            }
        }
        ClaimVerifierCompositionRefusal::UnadmittedProofClass { .. }
        | ClaimVerifierCompositionRefusal::UnacceptedProofClass { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::ProofClass,
            }
        }
        ClaimVerifierCompositionRefusal::NonMemoryOnlyProofMaterialForm { .. }
        | ClaimVerifierCompositionRefusal::ProofMaterialLengthOutOfBounds { .. }
        | ClaimVerifierCompositionRefusal::UnacceptedProofMaterialForm { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::ProofMaterialForm,
            }
        }
        ClaimVerifierCompositionRefusal::UnadmittedVerifierKeyForm { .. }
        | ClaimVerifierCompositionRefusal::UnacceptedVerifierKeyForm { .. }
        | ClaimVerifierCompositionRefusal::KeyQueryLimitOutOfBounds { .. }
        | ClaimVerifierCompositionRefusal::NonPrimaryPqVerifierKeyForm { .. } => {
            ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::VerifierKeyForm,
            }
        }
        ClaimVerifierCompositionRefusal::InvalidClassicalVerifierKeyForm { .. } => {
            ClaimVerifierRefusalDetail::SlotRelationRefusal {
                relation: ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys,
            }
        }
        ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch { .. }
        | ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation { .. } => {
            ClaimVerifierRefusalDetail::SlotRelationRefusal {
                relation: ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
            }
        }
    }
}

fn extract_unconsumed(body: ClaimVerifierPayloadBody) -> ClaimVerifierUnconsumedInput {
    match body {
        ClaimVerifierPayloadBody::VoucherRequest(req) => {
            ClaimVerifierUnconsumedInput::VoucherRequest(Some(req.into_parts().raw_proof_material))
        }
        ClaimVerifierPayloadBody::KeyQuery(_) => ClaimVerifierUnconsumedInput::KeyQuery,
        ClaimVerifierPayloadBody::VoucherVerification(verify) => {
            ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                verify.into_parts().voucher,
            )))
        }
    }
}

const fn outer_edge_error(kind: ClaimVerifierOuterEdgeRefusalKind) -> ClaimVerifierSubstituteError {
    match kind {
        ClaimVerifierOuterEdgeRefusalKind::TransportTimeout => {
            ClaimVerifierSubstituteError::TransportTimeout
        }
        ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable => {
            ClaimVerifierSubstituteError::EndpointUnavailable
        }
        ClaimVerifierOuterEdgeRefusalKind::RateLimited => ClaimVerifierSubstituteError::RateLimited,
        ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused => {
            ClaimVerifierSubstituteError::TlsHandshakeRefused
        }
    }
}

fn handle_query_keys(
    sub: &ClaimVerifierPortSubstitute,
    params: &ClaimVerifierPortParams,
    query: VerifierKeyQueryInput,
) -> ClaimVerifierPortReturn {
    let member_id = params.plan_params.member_id();
    if let Err(err) = query
        .tls_profile()
        .decode_receipt(TlsProfileDescriptorReceiptParams {
            accepted_form: params.plan_params.required_tls_profile_form(),
        })
    {
        return Err(ClaimVerifierError::value_refusal(
            ClaimVerifierMemberErrorConstructorParams {
                member_id,
                unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
                source: Box::new(ClaimVerifierSubstituteError::TlsProfileDecode(err)),
            },
        ));
    }

    let input_form = query.input_form();
    let max_keys = usize::from(input_form.max_keys_returned);
    let filter_id = query.filter_verifier_key_id().copied();
    let matched: Vec<VerifierKeyRecord> = {
        let guard = sub.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .registered_keys
            .iter()
            .filter(|(scope, entry)| {
                scope.chain_id == *query.chain_id()
                    && scope.registry_contract == *query.registry_contract()
                    && entry.record.key_form() == input_form.verifier_key_form
                    && filter_id.is_none_or(|id| id == *entry.record.verifier_key_id())
            })
            .take(max_keys)
            .map(|(_, entry)| entry.record)
            .collect()
    };

    if matched.is_empty() {
        return Err(ClaimVerifierError::value_refusal(
            ClaimVerifierMemberErrorConstructorParams {
                member_id,
                unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
                source: Box::new(ClaimVerifierSubstituteError::NoMatchingVerifierKeys),
            },
        ));
    }
    let keys = VerifierKeySet::try_new(VerifierKeySetConstructorParams { records: matched })
        .map_err(|err| {
            ClaimVerifierError::value_refusal(ClaimVerifierMemberErrorConstructorParams {
                member_id,
                unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
                source: Box::new(ClaimVerifierSubstituteError::DeclarationEnvelope(err)),
            })
        })?;
    let output_form = QueriedVerifierKeysOutputForm {
        caip2_namespace: input_form.caip2_namespace,
        principal_form: input_form.principal_form,
        verifier_key_form: input_form.verifier_key_form,
        max_keys_returned: input_form.max_keys_returned,
    };
    let output = VerifierKeyQueryOutput::try_new(VerifierKeyQueryOutputConstructorParams {
        output_form,
        keys,
    })
    .map_err(|err| {
        ClaimVerifierError::value_refusal(ClaimVerifierMemberErrorConstructorParams {
            member_id,
            unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
            source: Box::new(ClaimVerifierSubstituteError::DeclarationEnvelope(err)),
        })
    })?;
    Ok(ClaimVerifierOutput {
        body: ClaimVerifierOutputBody::QueriedKeys(output),
    })
}

fn execute_invoke_sync(
    sub: &ClaimVerifierPortSubstitute,
    params: ClaimVerifierPortParams,
    payload: ClaimVerifierPayload,
) -> (ClaimVerifierSubstituteServiceMode, ClaimVerifierPortReturn) {
    let input_form = payload.input_form_descriptor();
    let mode = sub.service_mode();
    let acceptance_deps = ClaimVerifierAcceptanceDeps {};
    if let Err(refusal) = admit_claim_verifier_composition(
        &acceptance_deps,
        ClaimVerifierAcceptanceParams {
            declaration: sub.declaration.clone(),
            plan_params: params.plan_params.clone(),
            bound_signature_schemes: sub.bound_signature_schemes.clone(),
        },
        ClaimVerifierAcceptancePayload {
            input_form,
            key_status_expectation: pre_rpc_key_status_expectation(input_form),
        },
    ) {
        let detail = map_composition_refusal(&refusal);
        return (
            mode,
            Err(ClaimVerifierError::family_refusal(
                ClaimVerifierRefusalConstructorParams {
                    member_id: params.plan_params.member_id(),
                    unconsumed: extract_unconsumed(payload.body),
                    detail,
                },
            )),
        );
    }

    if let Some(outer_edge_kind) = mode.outer_edge_refusal() {
        return (
            mode,
            Err(ClaimVerifierError::pre_effect_failure(
                ClaimVerifierMemberErrorConstructorParams {
                    member_id: params.plan_params.member_id(),
                    unconsumed: extract_unconsumed(payload.body),
                    source: Box::new(outer_edge_error(outer_edge_kind)),
                },
            )),
        );
    }

    let call_timestamp_unix_seconds = payload.context.call_timestamp_unix_seconds();
    let result = match payload.body {
        ClaimVerifierPayloadBody::VoucherRequest(req) => {
            handle_request_voucher(sub, &params, call_timestamp_unix_seconds, req)
        }
        ClaimVerifierPayloadBody::KeyQuery(query) => handle_query_keys(sub, &params, query),
        ClaimVerifierPayloadBody::VoucherVerification(verify) => {
            handle_verify_voucher(sub, &params, call_timestamp_unix_seconds, verify)
        }
    };
    (mode, result)
}

fn emit_invoke_event(result: &ClaimVerifierPortReturn, duration_micros: u64) {
    match result {
        Ok(output) => {
            let output_form = output.output_form_descriptor();
            tracing::info!(
                operation = output.operation_kind().name(),
                output_form = ?output_form,
                duration_micros = duration_micros,
                "claim_verifier_port_substitute invoke succeeded"
            );
        }
        Err(error) => {
            tracing::warn!(
                member = error.member_id().name(),
                operation = error.operation_kind().name(),
                disposition = error.disposition().name(),
                recovery_action = error.recovery_action().name(),
                refusal_detail = %RefusalDetailSummary(error.refusal_detail()),
                duration_micros = duration_micros,
                "claim_verifier_port_substitute invoke refused"
            );
        }
    }
}

impl IClaimVerifierPort for ClaimVerifierPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        let started_at = Instant::now();
        let member_id = params.plan_params.member_id();
        let operation_kind = params.plan_params.operation_kind();
        let idempotency_key = payload.context.idempotency_key();
        let (service_mode, result) = execute_invoke_sync(self, params, payload);
        let duration_micros = elapsed_micros(started_at);
        let span = tracing::info_span!(
            "claim_verifier_port_substitute.invoke",
            scope_kind = idempotency_key.execution_scope_kind().name(),
            issued_at_unix_millis = idempotency_key.issued_at_unix_millis(),
            correlation_id = %HexBytes(idempotency_key.correlation_id()),
            stage_identity_digest = %HexBytes(idempotency_key.stage_identity_digest()),
            member = member_id.name(),
            operation = operation_kind.name(),
            service_mode = service_mode.name(),
        );
        Box::pin(
            async move {
                emit_invoke_event(&result, duration_micros);
                result
            }
            .instrument(span),
        )
    }
}
