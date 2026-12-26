//! Reusable four-slot consumer-contract runner [`run_submission_consumer_contract`] for [`super`].

use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::acceptance::admit_submission_composition;
use crate::declaration::{SubmissionMemberDeclaration, SubmissionOperationKind};

use super::contract_consumer_checks::{run_boundary_checks, run_unaccepted_variant_checks};
use super::contract_consumer_malformed::{
    MalformedCheckRequest, MalformedSuiteInput, run_malformed_encoding_checks,
    run_single_malformed_check,
};
use super::contract_samples::{ContractRunnerDomain, InvocationSequence};
use super::contract_types::{
    checked_inc, enumerate_admitted_combinations, input_forms_for_plan, validate_runner_config,
};
use super::contract_verify::{ValidCaseRequest, execute_valid_case};
use super::interface::SubmissionCallDeps;
use super::interface_contract::{
    SubmissionConsumerContractDeps, SubmissionConsumerContractFuture,
    SubmissionConsumerContractParams, SubmissionConsumerContractPayload,
    SubmissionConsumerContractSuccessReturn, SubmissionConsumerRegressionCase,
    SubmissionContractCheckKind, SubmissionContractError,
};

async fn replay_consumer_regression(
    declaration: &SubmissionMemberDeclaration,
    call_deps: &SubmissionCallDeps<'_>,
    regression: &SubmissionConsumerRegressionCase,
    sequence: &mut InvocationSequence,
) -> Result<(), SubmissionContractError> {
    match regression.check {
        SubmissionContractCheckKind::ValidSubmitFresh
        | SubmissionContractCheckKind::ValidQueryReceipt
        | SubmissionContractCheckKind::ValidProvisionalHook
        | SubmissionContractCheckKind::AcceptedCombination
        | SubmissionContractCheckKind::BoundaryAtLimit => {
            let identity = sequence.next_invocation(regression.check)?;
            execute_valid_case(ValidCaseRequest {
                declaration,
                call_deps,
                plan_params: &regression.plan_params,
                intent_action: regression.intent_action,
                use_resume_envelope: false,
                identity,
                sample_seed: regression.sample_seed,
                check: regression.check,
            })
            .await
        }
        SubmissionContractCheckKind::ValidSubmitResume => {
            let identity = sequence.next_invocation(regression.check)?;
            execute_valid_case(ValidCaseRequest {
                declaration,
                call_deps,
                plan_params: &regression.plan_params,
                intent_action: regression.intent_action,
                use_resume_envelope: true,
                identity,
                sample_seed: regression.sample_seed,
                check: regression.check,
            })
            .await
        }
        SubmissionContractCheckKind::UnacceptedFormVariant
        | SubmissionContractCheckKind::NonzeroPaidSponsorshipRefusal
        | SubmissionContractCheckKind::BoundaryOutsideLimit => {
            let input_forms =
                input_forms_for_plan(&regression.plan_params, regression.intent_action);
            if admit_submission_composition(declaration, &regression.plan_params, input_forms)
                .is_ok()
            {
                return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
                    check: regression.check,
                });
            }
            Ok(())
        }
        SubmissionContractCheckKind::ReplayPolicyRefusal => {
            let mut input_forms =
                input_forms_for_plan(&regression.plan_params, regression.intent_action);
            input_forms.replay_keying_mode = ReplayKeyingModeIdentifier::VoucherIdentifier;
            if admit_submission_composition(declaration, &regression.plan_params, input_forms)
                .is_ok()
            {
                return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
                    check: regression.check,
                });
            }
            Ok(())
        }
        SubmissionContractCheckKind::MalformedSignedIntent
        | SubmissionContractCheckKind::MalformedTlsProfile
        | SubmissionContractCheckKind::MalformedSponsorshipEnvelope
        | SubmissionContractCheckKind::MalformedQuotaAllowance => {
            let identity = sequence.next_invocation(regression.check)?;
            run_single_malformed_check(MalformedCheckRequest {
                declaration,
                call_deps,
                plan_params: &regression.plan_params,
                intent_action: regression.intent_action,
                malformed_raw_bytes: regression.malformed_raw_bytes.as_deref(),
                identity,
                sample_seed: regression.sample_seed,
                check: regression.check,
            })
            .await
        }
    }
}

/// Reusable four-slot consumer-contract runner proving accepted related multi-input tuples succeed, every unaccepted closed form-descriptor variant (including secret-backed `SingleUseFormDescriptor`) is refused, declared bounds hold at the limit and refuse just outside, and every malformed encoding under an accepted descriptor fails with `SubmissionDisposition::ValueRefusal` returning move-only `SignedIntentProduct` intact (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONSUMER-CONTRACT-PASSED@v2
/// // Contract: run_submission_consumer_contract validates config, replays regressions, checks accepted tuples, unaccepted variants, declared bounds, and malformed-encoding ValueRefusal with constant-time-equal move-only SignedIntentProduct recovery.
/// // Arrange: a compact SelfFunded Base SubmissionMemberDeclaration, a conforming adapter that decodes SignedIntentProduct and TlsProfileDescriptor via receipt decoders and returns SignedIntentProduct on refusal, SubmissionCallDeps, and runner params with proptest_cases = 1.
/// // Act: invoke run_submission_consumer_contract and poll the returned Send future to completion.
/// // Assert: returns Ok with strictly positive accepted_combinations_verified, rejected_variant_cases_verified, boundary_cases_verified, and malformed_cases_verified.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor, SignedIntentReceiptParams,
/// };
/// use protocol_products::key_commitment::{
///     TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
/// };
/// use submission_port::call::{
///     SubmissionCallDepsOverrides, SubmissionConsumerContractDepsOverrides,
///     SubmissionConsumerContractParamsOverrides, build_submission_call_deps,
///     build_submission_consumer_contract_deps, build_submission_consumer_contract_params,
///     build_submission_consumer_contract_payload, run_submission_consumer_contract,
/// };
/// use submission_port::declaration::{
///     SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionIdentifier,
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
/// struct DocConsumerPort;
/// impl ISubmissionPort for DocConsumerPort {
///     fn invoke<'a>(
///         &'a self,
///         params: SubmissionPortParams,
///         payload: SubmissionPortPayload,
///     ) -> SubmissionPortFuture<'a> {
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
///                                     identifier: Some(SubmissionIdentifier::SelfFunded),
///                                     detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
///                                         slot: SubmissionSlotIdentifier::SignedIntent,
///                                     },
///                                     unconsumed_signed_intent: Some(fresh.signed_intent),
///                                 },
///                             },
///                         ));
///                     };
///                     if fresh
///                         .tls_profile
///                         .decode_receipt(TlsProfileDescriptorReceiptParams {
///                             accepted_form: params.plan_params.tls_profile_form(),
///                         })
///                         .is_err()
///                     {
///                         return Err(SubmissionError::from_typed_refusal(
///                             TypedSubmissionRefusalErrorParams {
///                                 refusal: TypedSubmissionRefusal::PreEffect {
///                                     disposition: PreEffectSubmissionDisposition::ValueRefusal,
///                                     identifier: Some(SubmissionIdentifier::SelfFunded),
///                                     detail: PreEffectSubmissionRefusalDetail::TlsProfileRefused {
///                                         form_descriptor: fresh.tls_profile.form_descriptor(),
///                                     },
///                                     unconsumed_signed_intent: Some(fresh.signed_intent),
///                                 },
///                             },
///                         ));
///                     }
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
///             let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
///                 form_descriptor: form,
///                 view: SubmissionReceiptView {
///                     identifier: SubmissionIdentifier::SelfFunded,
///                     funding_mode: params.plan_params.funding_mode(),
///                     finality_mode: params.plan_params.finality_mode(),
///                     settlement_status: status,
///                     settlement_tier: params.plan_params.minimum_confirmation_tier(),
///                     deduplication_key: dedup,
///                     tx_or_operation_id: [0x9A_u8; BYTES64_IDENTIFIER_BYTES],
///                     settled_at_unix_millis: 1_700_000_010_000,
///                     sponsorship_units_consumed: 0,
///                 },
///             })
///             .unwrap_or_else(|_| unreachable!());
///             Ok(SubmissionOutput::Receipt(receipt))
///         })
///     }
/// }
///
/// // Arrange
/// let decl = build_submission_member_declaration(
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
/// let port = DocConsumerPort;
/// let port_ref: &dyn ISubmissionPort = &port;
/// let call_deps = build_submission_call_deps(
///     BTreeMap::from([(SubmissionIdentifier::SelfFunded, port_ref)]),
///     SubmissionCallDepsOverrides,
/// );
/// let deps = build_submission_consumer_contract_deps(
///     &decl,
///     &call_deps,
///     SubmissionConsumerContractDepsOverrides,
/// );
/// let params = build_submission_consumer_contract_params(
///     SubmissionConsumerContractParamsOverrides {
///         proptest_cases: Some(1),
///         seed: Some(13),
///     },
/// );
/// let payload = build_submission_consumer_contract_payload(Default::default());
///
/// // Act
/// let mut fut = run_submission_consumer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("unexpected Pending".into()),
/// };
///
/// // Assert
/// assert!(report.accepted_combinations_verified > 0);
/// assert!(report.rejected_variant_cases_verified > 0);
/// assert!(report.boundary_cases_verified > 0);
/// assert!(report.malformed_cases_verified > 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_submission_consumer_contract<'a>(
    deps: &SubmissionConsumerContractDeps<'a>,
    params: SubmissionConsumerContractParams,
    payload: SubmissionConsumerContractPayload,
) -> SubmissionConsumerContractFuture<'a> {
    let declaration = deps.declaration;
    let call_deps = deps.call_deps;
    Box::pin(async move {
        validate_runner_config(
            declaration,
            call_deps,
            params.proptest_cases,
            &payload.target_chain_ids,
        )?;
        let plans = enumerate_admitted_combinations(declaration, &payload.target_chain_ids)?;
        let Some(&base_action) = declaration.accepted_actions().first() else {
            return Err(SubmissionContractError::NoAdmittedCombinationFound {
                identifier: declaration.identifier(),
            });
        };
        let Some(base_plan) = plans
            .iter()
            .find(|p| p.operation_kind() == SubmissionOperationKind::SubmitIntent)
            .or_else(|| plans.first())
        else {
            return Err(SubmissionContractError::NoAdmittedCombinationFound {
                identifier: declaration.identifier(),
            });
        };

        let mut sequence = InvocationSequence::new(ContractRunnerDomain::Consumer);

        // 1. Persisted regression cases replayed first
        let mut regressions_replayed = 0_usize;
        for regression in &payload.regression_cases {
            replay_consumer_regression(declaration, call_deps, regression, &mut sequence).await?;
            checked_inc(&mut regressions_replayed, regression.check)?;
        }

        // 2. Accepted related multi-input combinations
        let mut accepted_combinations_verified = 0_usize;
        for (idx, plan_params) in plans.iter().enumerate() {
            let sample_seed = params
                .seed
                .wrapping_add(u64::try_from(idx).unwrap_or(0).wrapping_mul(101));
            let identity =
                sequence.next_invocation(SubmissionContractCheckKind::AcceptedCombination)?;
            execute_valid_case(ValidCaseRequest {
                declaration,
                call_deps,
                plan_params,
                intent_action: base_action,
                use_resume_envelope: false,
                identity,
                sample_seed,
                check: SubmissionContractCheckKind::AcceptedCombination,
            })
            .await?;
            checked_inc(
                &mut accepted_combinations_verified,
                SubmissionContractCheckKind::AcceptedCombination,
            )?;
        }

        // 3. Unaccepted closed form-descriptor variants
        let rejected_variant_cases_verified =
            run_unaccepted_variant_checks(declaration, base_plan, base_action)?;

        // 4. Declared bounds: at-limit acceptance + just-outside-limit refusal
        let boundary_cases_verified = run_boundary_checks(
            declaration,
            call_deps,
            base_plan,
            base_action,
            params.seed,
            &mut sequence,
        )
        .await?;

        // 5. Malformed encodings under accepted descriptors: ValueRefusal + intact move-only recovery
        let malformed_cases_verified = run_malformed_encoding_checks(MalformedSuiteInput {
            declaration,
            call_deps,
            plans: &plans,
            base_action,
            proptest_cases: params.proptest_cases,
            seed: params.seed,
            sequence: &mut sequence,
        })
        .await?;

        Ok(SubmissionConsumerContractSuccessReturn {
            accepted_combinations_verified,
            rejected_variant_cases_verified,
            boundary_cases_verified,
            malformed_cases_verified,
            regressions_replayed,
        })
    })
}
