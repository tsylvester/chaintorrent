//! [`HedgedResolutionStage::try_new`] and [`IResolutionStagePort`] implementation enforcing pre-decode `SI-20`, acceptance, envelope alignment, and dispatch.

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};
use resolution_stage_port::acceptance::{
    ResolutionStageAcceptanceParams, ResolutionStageCompositionRefusal,
    admit_resolution_stage_composition,
};
use resolution_stage_port::declaration::{
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionStageDeclarationError,
    ResolutionStageInvocationEnvelope, ResolutionStageOutput, ResolutionStagePayload,
    ResolutionStagePortParams,
};
use resolution_stage_port::error::{
    DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParams,
};
use resolution_stage_port::port::{IResolutionStagePort, ResolutionStageCallFuture};

use crate::declaration::{
    hedged_resolution_member_declaration, verify_member_declaration_conformance,
};
use crate::error::HedgedResolutionError;

use super::interface::{
    HedgedResolutionConstructReturn, HedgedResolutionConstructorParams, HedgedResolutionStage,
};
use super::resume::execute_resume_by_key;
use super::resume_helpers::{BoxedStageResult, build_refusal_with_fallback};
use super::stage_fresh::execute_fresh;
use super::stage_helpers::{
    capability_for_cross_slot_relation, envelope_operation_and_form, extract_unconsumed_inputs,
};

impl HedgedResolutionStage {
    /// Constructs a validated [`HedgedResolutionStage`] enforcing canonical declaration conformance, `SI-20` mode-to-remote parity, and `DefaultHedged` idempotency-store custody authority.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: PR-03, SI-20, XA-04, BRANCH-NEW-VALID, BRANCH-STAGE-ACCESSORS-AND-DEBUG-SECRET-FREE
    /// // Contract: HedgedResolutionStage::try_new constructs a CacheOnly stage when remote deps and remote config are None, exposes read-only accessors matching canonical declaration, and formats secret-free Debug metadata.
    /// // Arrange: CacheOnly Settings admitted from JSON, local runtime config, and local deps with remote: None.
    /// // Act: invoke HedgedResolutionStage::try_new, read settings()/declaration()/runtime_config(), and format Debug output.
    /// // Assert: construction succeeds, accessors match CacheOnly and hedged_resolution_member_declaration(), and Debug contains HedgedResolutionStage.
    /// use std::collections::BTreeMap;
    /// use cas_port::call::{CasCallDepsOverrides, CasCallParamsOverrides, build_cas_call_deps, build_cas_call_params};
    /// use clock_port::call::{CallClockDepsOverrides, CallClockParamsOverrides, build_call_clock_deps, build_call_clock_params};
    /// use concrete_resolution_stage::concrete::{
    ///     HedgedResolutionConstructorParams, HedgedResolutionDeps, HedgedResolutionLocalDeps,
    ///     HedgedResolutionLocalRuntimeConfig, HedgedResolutionRuntimeConfig, HedgedResolutionStage,
    /// };
    /// use concrete_resolution_stage::declaration::hedged_resolution_member_declaration;
    /// use concrete_resolution_stage::settings::Settings;
    /// use hashing_port::call::{HashingCallDepsOverrides, HashingCallParamsOverrides, build_hashing_call_deps, build_hashing_call_params};
    /// use ingest_port::call::{IngestCallDepsOverrides, IngestCallParamsOverrides, build_ingest_call_deps, build_ingest_call_params};
    /// use resolution_stage_port::declaration::ResolutionOperatingMode;
    /// use storage_port::call::{StorageCallDepsConstructorParamsOverrides, StorageCallParamsOverrides, build_storage_call_deps, build_storage_call_params};
    ///
    /// // Arrange
    /// let settings = Settings::admit_json_bytes(br#"{"operating_mode":"cache_only"}"#)
    ///     .map_err(|err| err.to_string())?;
    /// let local_config = HedgedResolutionLocalRuntimeConfig {
    ///     cas_serve_params: build_cas_call_params(CasCallParamsOverrides::default()),
    ///     cas_commit_params: build_cas_call_params(CasCallParamsOverrides::default()),
    ///     cas_inspect_params: build_cas_call_params(CasCallParamsOverrides::default()),
    ///     ingest_fetch_params: build_ingest_call_params(IngestCallParamsOverrides::default()),
    ///     ingest_probe_params: build_ingest_call_params(IngestCallParamsOverrides::default()),
    ///     hashing_commit_params: build_hashing_call_params(HashingCallParamsOverrides::default()),
    ///     storage_read_params: build_storage_call_params(StorageCallParamsOverrides::default()),
    ///     storage_write_params: build_storage_call_params(StorageCallParamsOverrides::default()),
    ///     clock_read_params: build_call_clock_params(CallClockParamsOverrides::default()),
    ///     clock_wait_params: build_call_clock_params(CallClockParamsOverrides::default()),
    /// };
    /// let local_deps = HedgedResolutionLocalDeps {
    ///     cas: build_cas_call_deps(CasCallDepsOverrides::default()),
    ///     ingest: build_ingest_call_deps(BTreeMap::new(), IngestCallDepsOverrides::default()),
    ///     hashing: build_hashing_call_deps(HashingCallDepsOverrides::default()),
    ///     storage: build_storage_call_deps(StorageCallDepsConstructorParamsOverrides::default()),
    ///     clock: build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default()),
    /// };
    /// let params = HedgedResolutionConstructorParams {
    ///     settings,
    ///     runtime_config: HedgedResolutionRuntimeConfig { local: local_config, remote: None },
    ///     deps: HedgedResolutionDeps { local: local_deps, remote: None },
    /// };
    ///
    /// // Act
    /// let stage = HedgedResolutionStage::try_new(params).map_err(|err| err.to_string())?;
    /// let debug_text = format!("{stage:?}");
    ///
    /// // Assert
    /// assert_eq!(stage.settings().operating_mode(), ResolutionOperatingMode::CacheOnly);
    /// assert_eq!(*stage.declaration(), hedged_resolution_member_declaration());
    /// assert!(stage.runtime_config().remote.is_none());
    /// assert!(debug_text.contains("HedgedResolutionStage"));
    /// # Ok::<(), String>(())
    /// ```
    pub fn try_new(params: HedgedResolutionConstructorParams) -> HedgedResolutionConstructReturn {
        let mode = params.settings.operating_mode();
        match mode {
            ResolutionOperatingMode::CacheOnly => {
                // BRANCH-NEW-MODE-REMOTE-PRESENCE-MISMATCH
                if params.deps.remote.is_some() || params.runtime_config.remote.is_some() {
                    return Err(HedgedResolutionError::StageDeclaration(Box::new(
                        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                            operating_mode: mode,
                        },
                    )));
                }
            }
            ResolutionOperatingMode::DefaultHedged => {
                let (Some(remote_deps), Some(remote_config)) = (
                    params.deps.remote.as_ref(),
                    params.runtime_config.remote.as_ref(),
                ) else {
                    // BRANCH-NEW-MODE-REMOTE-PRESENCE-MISMATCH
                    return Err(HedgedResolutionError::StageDeclaration(Box::new(
                        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                            operating_mode: mode,
                        },
                    )));
                };
                // BRANCH-NEW-STORE-AUTHORITY-OR-RUN-KEY-INVALID
                let store_plan = &remote_config.idempotency_store_params.plan_params;
                let tables = store_plan.admitted_tables();
                let ops = store_plan.admitted_operations();
                let store_authorized = remote_config.run_key.scope_kind()
                    == IdempotencyScopeKind::SagaRun
                    && tables.contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)
                    && ops.contains(&IdempotencyStoreOperationKind::AcquireStageLease)
                    && ops.contains(&IdempotencyStoreOperationKind::ResumeStageByKey)
                    && ops.contains(&IdempotencyStoreOperationKind::SettleStageOutcome)
                    && remote_deps
                        .idempotency_store
                        .members
                        .contains_key(&remote_config.idempotency_store_params.identifier);
                if !store_authorized {
                    return Err(HedgedResolutionError::StageDeclaration(Box::new(
                        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                            operating_mode: ResolutionOperatingMode::DefaultHedged,
                        },
                    )));
                }
            }
        }

        // BRANCH-NEW-VALID
        let declaration = hedged_resolution_member_declaration();
        verify_member_declaration_conformance(&declaration)
            .map_err(|err| HedgedResolutionError::Declaration(Box::new(err)))?;
        Ok(Self {
            settings: params.settings,
            declaration,
            runtime_config: params.runtime_config,
            deps: params.deps,
        })
    }
}

impl IResolutionStagePort for HedgedResolutionStage {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        Box::pin(async move {
            execute_invoke(self, params, payload)
                .await
                .map_err(|err| *err)
        })
    }
}

async fn execute_invoke(
    stage: &HedgedResolutionStage,
    params: ResolutionStagePortParams,
    payload: ResolutionStagePayload,
) -> BoxedStageResult<ResolutionStageOutput> {
    let plan_operating_mode = params.plan_parameters.operating_mode();
    let plan_operation_kind = params.plan_parameters.operation_kind();

    // BRANCH-INVOKE-CACHE-ONLY-CONCRETE-FORBIDS-HEDGED-PLAN
    if stage.settings.operating_mode() == ResolutionOperatingMode::CacheOnly
        && plan_operating_mode != ResolutionOperatingMode::CacheOnly
    {
        let unconsumed = extract_unconsumed_inputs(payload.envelope);
        return Err(build_refusal_with_fallback(
            ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::ValueRefusal,
                operating_mode: plan_operating_mode,
                operation_kind: plan_operation_kind,
                failed_capability: ResolutionFailedCapability::CacheOnlyIsolation,
                recovery_action: ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
                detail: ResolutionStageRefusalDetail::CrossSlotRelationViolation {
                    relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
                },
                unconsumed_single_use_inputs: unconsumed,
            },
        ));
    }

    let (envelope_operation_kind, envelope_input_form) =
        envelope_operation_and_form(&payload.envelope);

    // BRANCH-INVOKE-CACHE-ONLY-FORBIDDEN-OPERATION
    if plan_operating_mode == ResolutionOperatingMode::CacheOnly {
        let candidates = [
            params.accepted_input_form.operation_kind(),
            payload.execution_context.operation_kind(),
            envelope_operation_kind,
            envelope_input_form.operation_kind(),
        ];
        for candidate in candidates {
            if let Ok(forbidden_operation) =
                DefaultHedgedOnlyOperation::try_from_operation_kind(candidate)
            {
                let unconsumed = extract_unconsumed_inputs(payload.envelope);
                return Err(build_refusal_with_fallback(
                    ResolutionStageRefusalErrorParams {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode: plan_operating_mode,
                        operation_kind: plan_operation_kind,
                        failed_capability: ResolutionFailedCapability::CacheOnlyIsolation,
                        recovery_action:
                            ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
                        detail: ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                            forbidden_operation,
                        },
                        unconsumed_single_use_inputs: unconsumed,
                    },
                ));
            }
        }
    }

    // BRANCH-INVOKE-ACCEPTANCE-CROSS-SLOT-OR-FORM-REFUSED
    let computed_output_form =
        match admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
            declaration: &stage.declaration,
            plan_parameters: &params.plan_parameters,
            input_form: params.accepted_input_form,
        }) {
            Ok(form) => form,
            Err(ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                relation,
                input_slot: _,
            }) => {
                let unconsumed = extract_unconsumed_inputs(payload.envelope);
                return Err(build_refusal_with_fallback(
                    ResolutionStageRefusalErrorParams {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode: plan_operating_mode,
                        operation_kind: plan_operation_kind,
                        failed_capability: capability_for_cross_slot_relation(relation),
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::CrossSlotRelationViolation {
                            relation,
                        },
                        unconsumed_single_use_inputs: unconsumed,
                    },
                ));
            }
            Err(
                ResolutionStageCompositionRefusal::UnsupportedOperatingMode { .. }
                | ResolutionStageCompositionRefusal::UnsupportedOperationKind { .. }
                | ResolutionStageCompositionRefusal::InputFormOperationMismatch { .. }
                | ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch { .. }
                | ResolutionStageCompositionRefusal::UnacceptedInputForm { .. }
                | ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot { .. }
                | ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
                | ResolutionStageCompositionRefusal::ConsentRequiredForOperation { .. }
                | ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible { .. }
                | ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch { .. }
                | ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch { .. }
                | ResolutionStageCompositionRefusal::UnsupportedFinalityMode { .. }
                | ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch { .. }
                | ResolutionStageCompositionRefusal::IrreversibleEffectDeclarationMismatch { .. }
                | ResolutionStageCompositionRefusal::IncompatibleCrashRepetitionPolicy { .. }
                | ResolutionStageCompositionRefusal::CompensableFinalityRequiredAfterEffect {
                    ..
                }
                | ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm { .. },
            ) => {
                let unconsumed = extract_unconsumed_inputs(payload.envelope);
                return Err(build_refusal_with_fallback(
                    ResolutionStageRefusalErrorParams {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode: plan_operating_mode,
                        operation_kind: plan_operation_kind,
                        failed_capability: ResolutionFailedCapability::ReceiptValidation,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: params.accepted_input_form.input_slot(),
                        },
                        unconsumed_single_use_inputs: unconsumed,
                    },
                ));
            }
        };

    // BRANCH-INVOKE-ENVELOPE-ALIGNMENT-REFUSED
    if computed_output_form != params.expected_output_form
        || payload.execution_context.operation_kind() != plan_operation_kind
        || envelope_operation_kind != plan_operation_kind
        || envelope_input_form != params.accepted_input_form
    {
        let unconsumed = extract_unconsumed_inputs(payload.envelope);
        return Err(build_refusal_with_fallback(
            ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::ValueRefusal,
                operating_mode: plan_operating_mode,
                operation_kind: plan_operation_kind,
                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: params.accepted_input_form.input_slot(),
                },
                unconsumed_single_use_inputs: unconsumed,
            },
        ));
    }

    match payload.envelope {
        ResolutionStageInvocationEnvelope::ResumeByKey(resume) => {
            execute_resume_by_key(stage, params, payload.execution_context, resume).await
        }
        ResolutionStageInvocationEnvelope::Fresh(fresh) => {
            execute_fresh(stage, params, payload.execution_context, *fresh).await
        }
    }
}
