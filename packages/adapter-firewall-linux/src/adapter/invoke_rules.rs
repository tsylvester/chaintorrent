//! Composition-refusal slot mapping, consent-trace projection, store-error wrapping, and store acquisition input builders for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use firewall_port::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, FirewallCompositionRefusal, admit_firewall_composition,
};
use firewall_port::declaration::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallDeclarationError,
    FirewallInputForms, FirewallMemberDeclaration, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPresenceNonce, FirewallRuleDigestParams,
    FirewallStagePlanParams,
};
use firewall_port::error::{FirewallError, FirewallPreEffectDisposition, FirewallReceiptSlot};
use firewall_port::port::{
    FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallConsentTraceDisposition, FirewallInput,
    FirewallPortInputFingerprintParams,
};
use firewall_port::reconcile::{
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintRecordConstructorParams,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalKind};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::error::{
    LinuxFirewallError, LinuxFirewallIdempotencyStoreErrorParams, LinuxFirewallOsDetail,
    LinuxFirewallOsDetailParams, LinuxFirewallOsFailureCategory,
    LinuxFirewallPortDeclarationRefusalParams, LinuxFirewallPreEffectOsFailureKind,
    LinuxFirewallPreEffectOsFailureParams,
};

use super::interface::{
    LINUX_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX, LINUX_FIREWALL_RULE_DIGEST_SLOT_INDEX,
    LinuxFirewallAdapter,
};
use super::telemetry::emit_lease_lapsed;

pub(super) fn outcome_slot_declaration() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

pub(super) fn expected_store_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: outcome_slot_declaration(),
    })
}

pub(super) const fn compute_consent_trace(
    operation: FirewallOperationKind,
    output_form: FirewallOutputFormDescriptor,
) -> FirewallConsentTraceDisposition {
    match (operation, output_form) {
        (
            FirewallOperationKind::FinalizeRule,
            FirewallOutputFormDescriptor::CommittedRuleActive { .. },
        ) => FirewallConsentTraceDisposition::PreConsentedApplied,
        (
            FirewallOperationKind::ApplyRule,
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                consent_policy: FirewallActiveConsentPolicy::Prompt,
                ..
            }
            | FirewallOutputFormDescriptor::CommittedRuleActive {
                consent_policy: FirewallActiveConsentPolicy::Prompt,
                ..
            },
        ) => FirewallConsentTraceDisposition::PromptShownAndApproved,
        (
            FirewallOperationKind::ApplyRule,
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
                ..
            }
            | FirewallOutputFormDescriptor::CommittedRuleActive {
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
                ..
            },
        ) => FirewallConsentTraceDisposition::PreConsentedApplied,
        (
            FirewallOperationKind::QueryRule,
            FirewallOutputFormDescriptor::ObservedRuleStatus { .. },
        ) => FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        (
            FirewallOperationKind::CompensateRule,
            FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
        ) => FirewallConsentTraceDisposition::CompensationNoPrompt,
        (
            FirewallOperationKind::ApplyRule
            | FirewallOperationKind::QueryRule
            | FirewallOperationKind::CompensateRule
            | FirewallOperationKind::FinalizeRule,
            FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. }
            | FirewallOutputFormDescriptor::CommittedRuleActive { .. }
            | FirewallOutputFormDescriptor::ObservedRuleStatus { .. }
            | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
        ) => FirewallConsentTraceDisposition::PreConsentedApplied,
    }
}

pub(super) const fn map_composition_refusal_to_slot(
    refusal: &FirewallCompositionRefusal,
) -> FirewallReceiptSlot {
    match refusal {
        FirewallCompositionRefusal::PlatformMismatch { .. }
        | FirewallCompositionRefusal::PrincipalFormMismatch { .. }
        | FirewallCompositionRefusal::OperationKindMismatch { .. }
        | FirewallCompositionRefusal::ConsentPolicyMismatch { .. }
        | FirewallCompositionRefusal::PrivilegeScopeMismatch { .. }
        | FirewallCompositionRefusal::TransportProtocolMismatch { .. }
        | FirewallCompositionRefusal::PortSelectionModeMismatch { .. }
        | FirewallCompositionRefusal::InterfaceScopeMismatch { .. }
        | FirewallCompositionRefusal::PortMappingPolicyMismatch { .. }
        | FirewallCompositionRefusal::DisallowedInterfaceReachability { .. }
        | FirewallCompositionRefusal::UnacceptedRuleForm { .. } => FirewallReceiptSlot::RuleSpec,
        FirewallCompositionRefusal::CrossSlotRelationViolation { .. } => {
            FirewallReceiptSlot::CrossSlotRelation
        }
        FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. } => {
            FirewallReceiptSlot::PresenceAuthorization
        }
        FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { .. }
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. }
        | FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. }
        | FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. }
        | FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => {
            FirewallReceiptSlot::StagePlanParameters
        }
    }
}

const fn refusal_progress_rank(refusal: &FirewallCompositionRefusal) -> u8 {
    match refusal {
        FirewallCompositionRefusal::PlatformMismatch { .. }
        | FirewallCompositionRefusal::PrincipalFormMismatch { .. }
        | FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { .. }
        | FirewallCompositionRefusal::OperationKindMismatch { .. }
        | FirewallCompositionRefusal::ConsentPolicyMismatch { .. }
        | FirewallCompositionRefusal::PrivilegeScopeMismatch { .. }
        | FirewallCompositionRefusal::TransportProtocolMismatch { .. }
        | FirewallCompositionRefusal::PortSelectionModeMismatch { .. }
        | FirewallCompositionRefusal::InterfaceScopeMismatch { .. }
        | FirewallCompositionRefusal::PortMappingPolicyMismatch { .. }
        | FirewallCompositionRefusal::DisallowedInterfaceReachability { .. }
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. } => 1_u8,
        FirewallCompositionRefusal::UnacceptedRuleForm { .. } => 2_u8,
        FirewallCompositionRefusal::CrossSlotRelationViolation { .. } => 3_u8,
        FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. } => 4_u8,
        FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. }
        | FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. }
        | FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => 5_u8,
    }
}

pub(super) fn check_resume_acceptance(
    declaration: &FirewallMemberDeclaration,
    plan_params: FirewallStagePlanParams,
    execution_scope: ExecutionIdempotencyScopeKind,
) -> Option<FirewallReceiptSlot> {
    let mut best_refusal: Option<FirewallCompositionRefusal> = None;
    let identifier = declaration.identifier();
    for principal_form in PrincipalIdFormDescriptor::ALL {
        let rule_spec = plan_params.expected_rule_form(identifier, principal_form);
        for active_presence in FirewallActivePresenceForm::ALL {
            let presence_authorization = active_presence.into_slot_form();
            let check = admit_firewall_composition(
                &FirewallAcceptanceDeps,
                FirewallAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params,
                    check_mode: FirewallAcceptanceMode::ReceiptCheck,
                    required_reachability: None,
                },
                FirewallAcceptancePayload {
                    input_forms: FirewallInputForms {
                        rule_spec,
                        presence_authorization,
                    },
                    expected_principal_form: Some(principal_form),
                    presence_single_use_form: Some(active_presence.single_use_form_descriptor()),
                    execution_scope: Some(execution_scope),
                },
            );
            match check {
                Ok(_) => return None,
                Err(refusal) => {
                    let replace = match &best_refusal {
                        None => true,
                        Some(current) => {
                            refusal_progress_rank(&refusal) > refusal_progress_rank(current)
                        }
                    };
                    if replace {
                        best_refusal = Some(refusal);
                    }
                }
            }
        }
    }
    let slot = best_refusal.map_or(FirewallReceiptSlot::StagePlanParameters, |refusal| {
        map_composition_refusal_to_slot(&refusal)
    });
    Some(slot)
}

pub(super) fn wrap_store_error_to_firewall(
    adapter: &LinuxFirewallAdapter,
    store_err: IdempotencyStoreError,
    unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
) -> FirewallError {
    if store_err.refusal_kind() == Some(IdempotencyStoreRefusalKind::LeaseLapsed) {
        emit_lease_lapsed(
            adapter
                .store_plan_params()
                .timing_policy()
                .lease_duration_millis(),
        );
    }
    let split = store_err.split_unconsumed_single_use_inputs();
    let error_without_inputs = split.error_without_inputs;
    let permits_recovery = error_without_inputs
        .disposition()
        .permits_single_use_recovery()
        && error_without_inputs.refusal_kind()
            != Some(IdempotencyStoreRefusalKind::ReplayedFailure);
    let linux_err = if permits_recovery {
        match LinuxFirewallError::try_from_idempotency_store(
            LinuxFirewallIdempotencyStoreErrorParams {
                error: error_without_inputs,
                unconsumed_presence_nonce,
            },
        ) {
            Ok(err) => err,
            Err(_) => {
                unreachable!("permits_recovery guarantees try_from_idempotency_store succeeds")
            }
        }
    } else {
        if let Some(nonce) = unconsumed_presence_nonce {
            let _ = nonce.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            });
        }
        LinuxFirewallError::from_idempotency_store_without_nonce(error_without_inputs)
    };
    linux_err.into_firewall_error()
}

pub(super) struct PreparedStoreAcquisition {
    pub(super) fingerprint_record: InputFingerprintRecord,
    pub(super) deduplication_identity: ServiceDeduplicationIdentity,
    pub(super) custody_slot: SingleUseCustodySlot,
    pub(super) active_presence_form: FirewallActivePresenceForm,
}

pub(super) fn build_store_acquisition_inputs(
    adapter: &LinuxFirewallAdapter,
    input: &FirewallInput,
    execution_key: &ExecutionStageIdempotencyKey,
    operation: FirewallOperationKind,
) -> Result<PreparedStoreAcquisition, LinuxFirewallError> {
    let fp_ctx = adapter.fingerprint_context();
    let make_decl_err = |error: FirewallDeclarationError| {
        LinuxFirewallError::from_firewall_declaration_refusal(
            LinuxFirewallPortDeclarationRefusalParams {
                error,
                unconsumed_presence_nonce: None,
            },
        )
    };
    let make_parse_err = || {
        LinuxFirewallError::from_pre_effect_os_failure(LinuxFirewallPreEffectOsFailureParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
            detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                backend: adapter.backend_kind(),
                operation,
                category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                os_errno: None,
                exit_status: None,
            }),
            unconsumed_presence_nonce: None,
        })
    };
    let composite_fingerprint = input
        .input_fingerprint(FirewallPortInputFingerprintParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            customization: fp_ctx.customization(),
            execution_key,
        })
        .map_err(make_decl_err)?;
    let rule_digest = input
        .rule_spec()
        .keyed_digest(FirewallRuleDigestParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            context: fp_ctx.customization(),
        })
        .map_err(make_decl_err)?;
    let Some(nonce) = input.presence_authorization() else {
        return Err(make_decl_err(
            FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce,
        ));
    };
    let presence_digest = nonce
        .keyed_digest(fp_ctx.digest_key(), fp_ctx.customization())
        .map_err(make_decl_err)?;
    let nonce_bytes = nonce
        .inspect_for_receipt(nonce.slot_form())
        .map_err(make_decl_err)?
        .to_vec();
    let active_presence_form = nonce.active_form();
    let su_form = active_presence_form.single_use_form_descriptor();
    let slot_rule = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: LINUX_FIREWALL_RULE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        },
        slot_digest: rule_digest,
    })
    .map_err(|_| make_parse_err())?;
    let slot_presence = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: LINUX_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
            single_use_form: su_form,
        },
        slot_digest: presence_digest,
    })
    .map_err(|_| make_parse_err())?;
    let fingerprint_record =
        InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
            composite_fingerprint,
            slots: vec![slot_rule, slot_presence],
        })
        .map_err(|_| make_parse_err())?;
    let deduplication_identity = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: input.rule_spec().rule_label().as_str().to_owned(),
        },
    )
    .map_err(|_| make_parse_err())?;
    let raw_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(nonce_bytes),
    })
    .map_err(|err| make_decl_err(FirewallDeclarationError::SingleUseWrapper(err)))?;
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX,
        slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
        value: SingleUseCustodyValue::RawWrapper(raw_wrapper),
    })
    .map_err(|_| make_parse_err())?;
    Ok(PreparedStoreAcquisition {
        fingerprint_record,
        deduplication_identity,
        custody_slot,
        active_presence_form,
    })
}
