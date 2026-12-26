//! Reusable four-slot producer-contract runner [`run_submission_producer_contract`] for [`super`].

use crate::declaration::{SubmissionOperationKind, SubmissionPlanParameters};

use super::contract_samples::{ContractRunnerDomain, InvocationSequence};
use super::contract_types::{checked_inc, enumerate_admitted_combinations, validate_runner_config};
use super::contract_verify::{ValidCaseRequest, execute_valid_case};
use super::interface_contract::{
    SubmissionContractCheckKind, SubmissionContractError, SubmissionProducerContractDeps,
    SubmissionProducerContractFuture, SubmissionProducerContractParams,
    SubmissionProducerContractPayload, SubmissionProducerContractSuccessReturn,
};

fn check_kind_for_operation(
    operation_kind: SubmissionOperationKind,
    use_resume_envelope: bool,
) -> SubmissionContractCheckKind {
    match operation_kind {
        SubmissionOperationKind::SubmitIntent => {
            if use_resume_envelope {
                SubmissionContractCheckKind::ValidSubmitResume
            } else {
                SubmissionContractCheckKind::ValidSubmitFresh
            }
        }
        SubmissionOperationKind::QueryReceipt => SubmissionContractCheckKind::ValidQueryReceipt,
        SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => {
            SubmissionContractCheckKind::ValidProvisionalHook
        }
    }
}

/// Reusable four-slot producer-contract runner proving every emitted `ISubmissionPort` output passes receipt-decoder conformance and inherited-property invariants across persisted regressions and every admitted input-form combination (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-PRODUCER-CONTRACT-PASSED@v2
/// // Contract: run_submission_producer_contract validates runner config, enumerates admitted combinations for both SelfFunded (RO-02) and Sponsored Paymaster (LC07/RO-01) adapters, invokes call_submission over seeded multi-sample valid inputs, and verifies receipt conformance and inherited properties.
/// // Arrange: compact SelfFunded and Sponsored Paymaster Base SubmissionMemberDeclarations, conforming echo ISubmissionPort adapters, SubmissionCallDeps, and runner params with proptest_cases = 1.
/// // Act: invoke run_submission_producer_contract for both SelfFunded and Sponsored Paymaster and poll each returned Send future to completion.
/// // Assert: both return Ok with positive combinations_verified and samples_verified and zero regressions_replayed.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor, SignedIntentReceiptParams,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use submission_port::call::{
///     SubmissionCallDepsOverrides, SubmissionProducerContractDepsOverrides,
///     SubmissionProducerContractParamsOverrides, build_submission_call_deps,
///     build_submission_producer_contract_deps, build_submission_producer_contract_params,
///     build_submission_producer_contract_payload, run_submission_producer_contract,
/// };
/// use submission_port::declaration::{
///     QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionDeduplicationKey,
///     SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
///     SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionPaymentClassForm,
///     SubmissionReceipt, SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor,
///     SubmissionReceiptView, SubmissionSettlementStatus, SubmissionSlotIdentifier,
///     build_submission_member_declaration,
/// };
/// use submission_port::error::{
///     PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
///     TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
/// };
/// use submission_port::port::{
///     ISubmissionPort, SubmissionInvocationEnvelope, SubmissionOutput, SubmissionPortFuture,
///     SubmissionPortParams, SubmissionPortPayload,
/// };
///
/// struct DocConformingPort(SubmissionIdentifier);
/// impl ISubmissionPort for DocConformingPort {
///     fn invoke<'a>(
///         &'a self,
///         params: SubmissionPortParams,
///         payload: SubmissionPortPayload,
///     ) -> SubmissionPortFuture<'a> {
///         let identifier = self.0;
///         Box::pin(async move {
///             let dedup = match payload.envelope {
///                 SubmissionInvocationEnvelope::Fresh(fresh) => {
///                     let Ok(view) = fresh.signed_intent.decode_receipt(SignedIntentReceiptParams {
///                         accepted_form: params.plan_params.signed_intent_form(),
///                     }) else {
///                         return Err(SubmissionError::from_typed_refusal(
///                             TypedSubmissionRefusalErrorParams {
///                                 refusal: TypedSubmissionRefusal::PreEffect {
///                                     disposition: PreEffectSubmissionDisposition::ValueRefusal,
///                                     identifier: Some(identifier),
///                                     detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
///                                         slot: SubmissionSlotIdentifier::SignedIntent,
///                                     },
///                                     unconsumed_signed_intent: Some(fresh.signed_intent),
///                                 },
///                             },
///                         ));
///                     };
///                     SubmissionDeduplicationKey::from_signed_intent_view(&view)
///                         .unwrap_or_else(|_| unreachable!())
///                 }
///                 SubmissionInvocationEnvelope::ResumeByKey(keyed) => keyed.deduplication_key,
///             };
///             let (form, status) = match params.plan_params.finality_mode() {
///                 SubmissionFinalityMode::Terminal => (
///                     SubmissionReceiptFormDescriptor::OnChainCommit,
///                     SubmissionSettlementStatus::BroadcastCommitted,
///                 ),
///                 SubmissionFinalityMode::Resumable => (
///                     SubmissionReceiptFormDescriptor::ConfirmedSettlement,
///                     SubmissionSettlementStatus::ConfirmedAtTier,
///                 ),
///                 SubmissionFinalityMode::Compensable => (
///                     SubmissionReceiptFormDescriptor::ProvisionalReservation,
///                     SubmissionSettlementStatus::ProvisionalReserved,
///                 ),
///             };
///             let units = if params.plan_params.funding_mode().is_sponsored() {
///                 params.plan_params.max_sponsor_units().min(1)
///             } else {
///                 0
///             };
///             let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
///                 form_descriptor: form,
///                 view: SubmissionReceiptView {
///                     identifier,
///                     funding_mode: params.plan_params.funding_mode(),
///                     finality_mode: params.plan_params.finality_mode(),
///                     settlement_status: status,
///                     settlement_tier: params.plan_params.minimum_confirmation_tier(),
///                     deduplication_key: dedup,
///                     tx_or_operation_id: [0x9A_u8; BYTES64_IDENTIFIER_BYTES],
///                     settled_at_unix_millis: 1_700_000_010_000,
///                     sponsorship_units_consumed: units,
///                 },
///             })
///             .unwrap_or_else(|_| unreachable!());
///             Ok(SubmissionOutput::Receipt(receipt))
///         })
///     }
/// }
///
/// // Arrange
/// let sf_decl = build_submission_member_declaration(
///     SubmissionMemberDeclarationConstructorParamsOverrides {
///         accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
///         accepted_signed_intent_forms: Some(BTreeSet::from([
///             SignedIntentFormDescriptor::EvmEip712,
///         ])),
///         accepted_tls_profile_forms: Some(BTreeSet::from([
///             TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         ])),
///         accepted_payment_classes: Some(BTreeSet::from([
///             SubmissionPaymentClassForm::NonzeroPaidNative,
///         ])),
///         accepted_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
///         ..Default::default()
///     },
/// );
/// let sp_decl = build_submission_member_declaration(
///     SubmissionMemberDeclarationConstructorParamsOverrides {
///         identifier: Some(SubmissionIdentifier::Paymaster),
///         funding_mode: Some(SubmissionFundingMode::Sponsored),
///         accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
///         accepted_signed_intent_forms: Some(BTreeSet::from([
///             SignedIntentFormDescriptor::EvmEip712,
///         ])),
///         accepted_tls_profile_forms: Some(BTreeSet::from([
///             TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         ])),
///         accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
///             SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
///         ])),
///         accepted_quota_allowance_forms: Some(BTreeSet::from([
///             QuotaAllowanceFormDescriptor::AllowedActions,
///         ])),
///         accepted_payment_classes: Some(BTreeSet::from([
///             SubmissionPaymentClassForm::ZeroPricedFreePath,
///         ])),
///         accepted_actions: Some(BTreeSet::from([IntentActionKind::Grant])),
///         ..Default::default()
///     },
/// );
/// let sf_port = DocConformingPort(SubmissionIdentifier::SelfFunded);
/// let sp_port = DocConformingPort(SubmissionIdentifier::Paymaster);
/// let sf_port_ref: &dyn ISubmissionPort = &sf_port;
/// let sp_port_ref: &dyn ISubmissionPort = &sp_port;
/// let call_deps = build_submission_call_deps(
///     BTreeMap::from([
///         (SubmissionIdentifier::SelfFunded, sf_port_ref),
///         (SubmissionIdentifier::Paymaster, sp_port_ref),
///     ]),
///     SubmissionCallDepsOverrides,
/// );
/// let sf_deps = build_submission_producer_contract_deps(
///     &sf_decl,
///     &call_deps,
///     SubmissionProducerContractDepsOverrides,
/// );
/// let sp_deps = build_submission_producer_contract_deps(
///     &sp_decl,
///     &call_deps,
///     SubmissionProducerContractDepsOverrides,
/// );
/// let params = build_submission_producer_contract_params(
///     SubmissionProducerContractParamsOverrides {
///         proptest_cases: Some(1),
///         seed: Some(7),
///     },
/// );
/// let payload = build_submission_producer_contract_payload(Default::default());
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut sf_fut = run_submission_producer_contract(&sf_deps, params, payload.clone());
/// let sf_report = match sf_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("unexpected Pending".into()),
/// };
/// let mut sp_fut = run_submission_producer_contract(&sp_deps, params, payload);
/// let sp_report = match sp_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("unexpected Pending".into()),
/// };
///
/// // Assert
/// assert_eq!(sf_report.regressions_replayed, 0);
/// assert!(sf_report.combinations_verified > 0);
/// assert!(sf_report.samples_verified >= sf_report.combinations_verified);
/// assert_eq!(sp_report.regressions_replayed, 0);
/// assert!(sp_report.combinations_verified > 0);
/// assert!(sp_report.samples_verified >= sp_report.combinations_verified);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_submission_producer_contract<'a>(
    deps: &SubmissionProducerContractDeps<'a>,
    params: SubmissionProducerContractParams,
    payload: SubmissionProducerContractPayload,
) -> SubmissionProducerContractFuture<'a> {
    let declaration = deps.declaration;
    let call_deps = deps.call_deps;
    Box::pin(async move {
        validate_runner_config(
            declaration,
            call_deps,
            params.proptest_cases,
            &payload.target_chain_ids,
        )?;
        let plans: Vec<SubmissionPlanParameters> =
            enumerate_admitted_combinations(declaration, &payload.target_chain_ids)?;
        let actions: Vec<protocol_products::intent_and_voucher_forms::IntentActionKind> =
            declaration.accepted_actions().iter().copied().collect();
        let Some(&first_action) = actions.first() else {
            return Err(SubmissionContractError::NoAdmittedCombinationFound {
                identifier: declaration.identifier(),
            });
        };

        let mut sequence = InvocationSequence::new(ContractRunnerDomain::Producer);

        let mut regressions_replayed = 0_usize;
        for regression in &payload.regression_cases {
            let use_resume_envelope =
                regression.check == SubmissionContractCheckKind::ValidSubmitResume;
            let identity = sequence.next_invocation(regression.check)?;
            execute_valid_case(ValidCaseRequest {
                declaration,
                call_deps,
                plan_params: &regression.plan_params,
                intent_action: regression.intent_action,
                use_resume_envelope,
                identity,
                sample_seed: regression.sample_seed,
                check: regression.check,
            })
            .await?;
            checked_inc(&mut regressions_replayed, regression.check)?;
        }

        let mut combinations_verified = 0_usize;
        let mut samples_verified = 0_usize;
        for (combo_idx, plan_params) in plans.iter().enumerate() {
            let combo_salt = u64::try_from(combo_idx).unwrap_or(0);
            for case_idx in 0..params.proptest_cases {
                let action_index = usize::try_from(case_idx)
                    .unwrap_or(0)
                    .checked_rem(actions.len())
                    .unwrap_or(0);
                let intent_action = actions.get(action_index).copied().unwrap_or(first_action);
                let sample_seed = params
                    .seed
                    .wrapping_add(combo_salt.wrapping_mul(1_009))
                    .wrapping_add(u64::from(case_idx));
                let primary_check = check_kind_for_operation(plan_params.operation_kind(), false);
                let primary_identity = sequence.next_invocation(primary_check)?;
                execute_valid_case(ValidCaseRequest {
                    declaration,
                    call_deps,
                    plan_params,
                    intent_action,
                    use_resume_envelope: false,
                    identity: primary_identity,
                    sample_seed,
                    check: primary_check,
                })
                .await?;
                checked_inc(&mut samples_verified, primary_check)?;

                if plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent {
                    let resume_check = check_kind_for_operation(plan_params.operation_kind(), true);
                    let resume_identity = sequence.next_invocation(resume_check)?;
                    execute_valid_case(ValidCaseRequest {
                        declaration,
                        call_deps,
                        plan_params,
                        intent_action,
                        use_resume_envelope: true,
                        identity: resume_identity,
                        sample_seed: sample_seed.wrapping_add(0x10_000),
                        check: resume_check,
                    })
                    .await?;
                    checked_inc(&mut samples_verified, resume_check)?;
                }
            }
            checked_inc(
                &mut combinations_verified,
                check_kind_for_operation(plan_params.operation_kind(), false),
            )?;
        }

        Ok(SubmissionProducerContractSuccessReturn {
            combinations_verified,
            samples_verified,
            regressions_replayed,
        })
    })
}
