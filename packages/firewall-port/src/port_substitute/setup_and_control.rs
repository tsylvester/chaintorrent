//! Setup validation, infallible factory construction, handle overrides, state transitions, virtual clock control, rule seeding/staging, and snapshots for [`super::FirewallPortSubstitute`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, NamespacedExecutionStageKeyParams,
    NamespacedStageKey,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState, SubstituteFromFactoryParams,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
    FirewallMemberDeclaration, FirewallOutputFormDescriptor, FirewallRuleAppliedStatus,
    FirewallRuleFormDescriptor, FirewallRuleSpec, FirewallStageEffectMode,
};
use crate::port::{
    FirewallConsentTraceDisposition, FirewallOutput, FirewallOutputConstructorParams,
    FirewallOutputVerifyParams,
};
use crate::reconcile::FirewallReconcileFingerprintContext;

use super::identifiers_and_errors::lock_state;
use super::interface::{
    AdvanceFirewallSubstituteClockParams, AdvanceFirewallSubstituteClockPayload,
    AdvanceFirewallSubstituteClockReturn, FirewallPortSubstitute,
    FirewallPortSubstituteConstructorParams, FirewallPortSubstituteTryNewReturn,
    FirewallSubstituteClockAdvanced, FirewallSubstituteControlError,
    FirewallSubstituteFromFactoryParams, FirewallSubstituteRuleSnapshot,
    FirewallSubstituteSetupError, FirewallSubstituteSnapshot, FirewallSubstituteState,
    FirewallSubstituteStateTransitioned, InspectFirewallSubstituteSnapshotParams,
    InspectFirewallSubstituteSnapshotPayload, OverrideSubstituteHandleStateParams,
    OverrideSubstituteHandleStatePayload, SeedFirewallHostRuleParams, SeedFirewallHostRulePayload,
    SeedFirewallHostRuleReturn, StageFirewallInFlightSpecParams, StageFirewallInFlightSpecPayload,
    StageFirewallInFlightSpecReturn, TransitionFirewallSubstituteStateParams,
    TransitionFirewallSubstituteStatePayload,
};
use super::interface_substitute::{StoredFirewallHostRule, SubstituteFirewallState};

const REQUIRED_STORE_OPERATIONS: [IdempotencyStoreOperationKind; 4] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::RenewStageLease,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

pub(super) fn validate_store_permissions(
    store_declaration: &IdempotencyStoreDeclaration,
    store_plan_params: &IdempotencyStorePlanParams,
) -> Result<(), FirewallSubstituteSetupError> {
    let required_table = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    if !store_plan_params
        .admitted_tables()
        .contains(&required_table)
        || !store_declaration
            .supported_tables()
            .contains(&required_table)
    {
        return Err(FirewallSubstituteSetupError::MissingRequiredStoreTable { required_table });
    }
    for required_operation in REQUIRED_STORE_OPERATIONS {
        if !store_plan_params
            .admitted_operations()
            .contains(&required_operation)
            || !store_declaration
                .supported_operations()
                .contains(&required_operation)
        {
            return Err(
                FirewallSubstituteSetupError::MissingRequiredStoreOperation { required_operation },
            );
        }
    }
    Ok(())
}

pub(super) fn new_empty_firewall_state(
    initial_state: FirewallSubstituteState,
    initial_unix_millis: u64,
) -> SubstituteFirewallState {
    SubstituteFirewallState {
        shared_active_state: initial_state,
        current_unix_millis: initial_unix_millis,
        host_rules: BTreeMap::new(),
        staged_specs: BTreeMap::new(),
        staged_presence_forms: BTreeMap::new(),
    }
}

fn project_rule_snapshot(stored: &StoredFirewallHostRule) -> FirewallSubstituteRuleSnapshot {
    FirewallSubstituteRuleSnapshot {
        rule_label: stored.rule_spec.rule_label().clone(),
        rule_form: stored.rule_spec.rule_form(),
        applied_status: stored.applied_status,
        effective_port_range: stored.effective_port_range,
        effective_interface_target: stored.effective_interface_target,
        port_mapping_status: stored.port_mapping_status,
        principal_form: stored.rule_spec.authorizing_principal().form_descriptor(),
        settled_fencing_token: stored.settled_fencing_token,
    }
}

fn derive_seed_projection_form_and_mode(
    rule_form: FirewallRuleFormDescriptor,
    applied_status: FirewallRuleAppliedStatus,
) -> (
    FirewallOutputFormDescriptor,
    FirewallStageEffectMode,
    FirewallConsentTraceDisposition,
) {
    let base = rule_form.base();
    match (rule_form, applied_status) {
        (
            FirewallRuleFormDescriptor::QueryRuleState { consent_policy, .. },
            FirewallRuleAppliedStatus::Absent
            | FirewallRuleAppliedStatus::Provisional
            | FirewallRuleAppliedStatus::CommittedActive
            | FirewallRuleAppliedStatus::CompensatedRemoved,
        ) => (
            FirewallOutputFormDescriptor::ObservedRuleStatus {
                base,
                consent_policy,
            },
            FirewallStageEffectMode::ReadOnlyInspection,
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        ),
        (
            FirewallRuleFormDescriptor::ApplyConsentedRule { consent_policy, .. },
            FirewallRuleAppliedStatus::Provisional,
        ) => (
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                base,
                consent_policy,
            },
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            match consent_policy {
                FirewallActiveConsentPolicy::Prompt => {
                    FirewallConsentTraceDisposition::PromptShownAndApproved
                }
                FirewallActiveConsentPolicy::PreConsented => {
                    FirewallConsentTraceDisposition::PreConsentedApplied
                }
            },
        ),
        (
            FirewallRuleFormDescriptor::ApplyConsentedRule { consent_policy, .. },
            FirewallRuleAppliedStatus::CommittedActive,
        ) => (
            FirewallOutputFormDescriptor::CommittedRuleActive {
                base,
                consent_policy,
            },
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Resumable,
            },
            match consent_policy {
                FirewallActiveConsentPolicy::Prompt => {
                    FirewallConsentTraceDisposition::PromptShownAndApproved
                }
                FirewallActiveConsentPolicy::PreConsented => {
                    FirewallConsentTraceDisposition::PreConsentedApplied
                }
            },
        ),
        (
            FirewallRuleFormDescriptor::FinalizeProvisionalRule { consent_policy, .. },
            FirewallRuleAppliedStatus::CommittedActive,
        ) => (
            FirewallOutputFormDescriptor::CommittedRuleActive {
                base,
                consent_policy,
            },
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallConsentTraceDisposition::PreConsentedApplied,
        ),
        (
            FirewallRuleFormDescriptor::CompensateRule { consent_policy, .. },
            FirewallRuleAppliedStatus::CompensatedRemoved,
        ) => (
            FirewallOutputFormDescriptor::CompensatedRuleRemoved {
                base,
                consent_policy,
            },
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallConsentTraceDisposition::CompensationNoPrompt,
        ),
        (
            FirewallRuleFormDescriptor::ApplyConsentedRule { consent_policy, .. },
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved,
        ) => (
            FirewallOutputFormDescriptor::ObservedRuleStatus {
                base,
                consent_policy: consent_policy.into_consent_policy(),
            },
            FirewallStageEffectMode::ReadOnlyInspection,
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        ),
        (
            FirewallRuleFormDescriptor::FinalizeProvisionalRule { consent_policy, .. },
            FirewallRuleAppliedStatus::Absent
            | FirewallRuleAppliedStatus::Provisional
            | FirewallRuleAppliedStatus::CompensatedRemoved,
        ) => (
            FirewallOutputFormDescriptor::ObservedRuleStatus {
                base,
                consent_policy: consent_policy.into_consent_policy(),
            },
            FirewallStageEffectMode::ReadOnlyInspection,
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        ),
        (
            FirewallRuleFormDescriptor::CompensateRule { consent_policy, .. },
            FirewallRuleAppliedStatus::Absent
            | FirewallRuleAppliedStatus::Provisional
            | FirewallRuleAppliedStatus::CommittedActive,
        ) => (
            FirewallOutputFormDescriptor::ObservedRuleStatus {
                base,
                consent_policy,
            },
            FirewallStageEffectMode::ReadOnlyInspection,
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        ),
    }
}

fn validate_spec_platform_and_principal(
    declared_identifier: FirewallIdentifier,
    rule_spec: &FirewallRuleSpec,
) -> Result<(), FirewallSubstituteControlError> {
    let actual_platform = rule_spec.rule_form().base().platform;
    if actual_platform != declared_identifier {
        return Err(FirewallSubstituteControlError::PlatformMismatch {
            declared_identifier,
            actual_platform,
        });
    }
    let accepted_form = rule_spec.authorizing_principal().form_descriptor();
    let _ = rule_spec
        .authorizing_principal()
        .decode_receipt(PrincipalIdReceiptParams { accepted_form })
        .map_err(|err| FirewallSubstituteControlError::InvalidPrincipalReceipt(Box::new(err)))?;
    Ok(())
}

impl FirewallPortSubstitute {
    /// Validates `initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `idempotency-store-port` registry/permissions, then constructs an empty stateful substitute.
    pub fn try_new(
        params: FirewallPortSubstituteConstructorParams,
    ) -> FirewallPortSubstituteTryNewReturn {
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(FirewallSubstituteSetupError::ZeroInitialTimestamp);
        }
        if params.idempotency_store.members.is_empty() {
            return Err(FirewallSubstituteSetupError::EmptyIdempotencyStoreMembers);
        }
        let Some(store_member) = params
            .idempotency_store
            .members
            .get(&params.store_identifier)
        else {
            return Err(
                FirewallSubstituteSetupError::UnregisteredIdempotencyStoreMember {
                    identifier: params.store_identifier,
                },
            );
        };
        if store_member.declaration.identifier() != params.store_identifier {
            return Err(
                FirewallSubstituteSetupError::UnregisteredIdempotencyStoreMember {
                    identifier: params.store_identifier,
                },
            );
        }
        validate_store_permissions(&store_member.declaration, &params.store_plan_params)?;
        Ok(Self {
            declaration: params.declaration,
            idempotency_store: params.idempotency_store,
            store_identifier: params.store_identifier,
            store_plan_params: params.store_plan_params,
            fingerprint_context: params.fingerprint_context,
            handle_state_override: None,
            shared_state: Arc::new(Mutex::new(new_empty_firewall_state(
                params.initial_state,
                params.initial_unix_millis,
            ))),
        })
    }

    /// Constructs a fresh stateful substitute infallibly from a validated [`super::FirewallSubstituteSubjectFactory`] and isolated `Healthy` store substitute.
    #[must_use]
    pub fn from_subject_factory(params: FirewallSubstituteFromFactoryParams) -> Self {
        let store_identifier = params.factory.store_declaration.identifier();
        let store_sub =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: params.factory.store_factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: params.initial_unix_millis,
                confined_namespace: Some(params.factory.store_plan_params.namespace().clone()),
            });
        let idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_identifier,
                IdempotencyStoreRegisteredMember {
                    declaration: params.factory.store_declaration,
                    port: Arc::new(store_sub),
                },
            )]),
        };
        Self {
            declaration: params.factory.declaration,
            idempotency_store,
            store_identifier,
            store_plan_params: params.factory.store_plan_params,
            fingerprint_context: params.factory.fingerprint_context,
            handle_state_override: None,
            shared_state: Arc::new(Mutex::new(new_empty_firewall_state(
                params.initial_state,
                params.initial_unix_millis.get(),
            ))),
        }
    }

    /// Borrows the validated [`FirewallMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &FirewallMemberDeclaration {
        &self.declaration
    }

    /// Returns the declared [`FirewallIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> FirewallIdentifier {
        self.declaration.identifier()
    }

    /// Borrows the durable [`IdempotencyStoreCallDeps`] collaborator registry.
    #[must_use]
    pub const fn idempotency_store(&self) -> &IdempotencyStoreCallDeps {
        &self.idempotency_store
    }

    /// Returns the registered durable [`IdempotencyStoreIdentifier`].
    #[must_use]
    pub const fn store_identifier(&self) -> IdempotencyStoreIdentifier {
        self.store_identifier
    }

    /// Borrows the holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn store_plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.store_plan_params
    }

    /// Borrows the validated [`FirewallReconcileFingerprintContext`].
    #[must_use]
    pub const fn fingerprint_context(&self) -> &FirewallReconcileFingerprintContext {
        &self.fingerprint_context
    }

    /// Returns the optional per-handle [`FirewallSubstituteState`] override.
    #[must_use]
    pub const fn handle_state_override(&self) -> Option<FirewallSubstituteState> {
        self.handle_state_override
    }

    /// Derives a sibling handle sharing the backing rule table, staged specs, virtual clock, and durable store while binding `params.state_override`.
    #[must_use]
    pub fn with_handle_state_override(
        &self,
        params: OverrideSubstituteHandleStateParams,
        _payload: OverrideSubstituteHandleStatePayload,
    ) -> Self {
        Self {
            declaration: self.declaration.clone(),
            idempotency_store: self.idempotency_store.clone(),
            store_identifier: self.store_identifier,
            store_plan_params: self.store_plan_params.clone(),
            fingerprint_context: self.fingerprint_context.clone(),
            handle_state_override: params.state_override,
            shared_state: Arc::clone(&self.shared_state),
        }
    }

    /// Transitions the shared active [`FirewallSubstituteState`] atomically under the single state mutex.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionFirewallSubstituteStateParams,
        _payload: TransitionFirewallSubstituteStatePayload,
    ) -> FirewallSubstituteStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.shared_active_state;
        guard.shared_active_state = params.target_state;
        FirewallSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances the deterministic virtual clock by `params.delta_millis` via `u64::checked_add` without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceFirewallSubstituteClockParams,
        _payload: AdvanceFirewallSubstituteClockPayload,
    ) -> AdvanceFirewallSubstituteClockReturn {
        let mut guard = lock_state(&self.shared_state);
        let previous_unix_millis = guard.current_unix_millis;
        let Some(current_unix_millis) = previous_unix_millis.checked_add(params.delta_millis)
        else {
            return Err(FirewallSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: previous_unix_millis,
                delta_millis: params.delta_millis,
            });
        };
        guard.current_unix_millis = current_unix_millis;
        Ok(FirewallSubstituteClockAdvanced {
            previous_unix_millis,
            current_unix_millis,
        })
    }

    /// Validates platform parity, principal receipt decoding, and [`FirewallOutput`] conformity, then seeds or clears (`Absent`) a simulated host firewall rule.
    pub fn seed_host_rule(
        &self,
        params: SeedFirewallHostRuleParams,
        payload: SeedFirewallHostRulePayload,
    ) -> SeedFirewallHostRuleReturn {
        validate_spec_platform_and_principal(self.declaration.identifier(), &payload.rule_spec)?;
        let (output_form, effect_mode, consent_trace_disposition) =
            derive_seed_projection_form_and_mode(
                payload.rule_spec.rule_form(),
                params.applied_status,
            );
        let verify_spec = if matches!(
            output_form,
            FirewallOutputFormDescriptor::ObservedRuleStatus { .. }
        ) {
            let query_form = FirewallRuleFormDescriptor::QueryRuleState {
                base: payload.rule_spec.rule_form().base(),
                consent_policy: payload.rule_spec.rule_form().consent_policy(),
            };
            FirewallRuleSpec::try_new(crate::declaration::FirewallRuleSpecConstructorParams {
                rule_label: payload.rule_spec.rule_label().clone(),
                rule_form: query_form,
                port_range: payload.rule_spec.port_range(),
                interface_target: payload.rule_spec.interface_target(),
                authorizing_principal: payload.rule_spec.authorizing_principal().clone(),
            })
            .map_err(|err| {
                FirewallSubstituteControlError::InvalidRuleProjection(Box::new(
                    crate::port::FirewallPortConstructionError::Declaration(err),
                ))
            })?
        } else {
            payload.rule_spec.clone()
        };
        let output_token = match output_form {
            FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => None,
            FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. }
            | FirewallOutputFormDescriptor::CommittedRuleActive { .. }
            | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => {
                params.settled_fencing_token
            }
        };
        let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
            rule_label: payload.rule_spec.rule_label().clone(),
            output_form,
            applied_status: params.applied_status,
            effective_port_range: payload.effective_port_range,
            effective_interface_target: payload.effective_interface_target,
            port_mapping_status: params.port_mapping_status,
            consent_trace_disposition,
            authorizing_principal: payload.rule_spec.authorizing_principal().clone(),
            settled_fencing_token: output_token,
        })
        .map_err(|err| FirewallSubstituteControlError::InvalidRuleProjection(Box::new(err)))?;
        let _ = output
            .verify_against_input_spec(FirewallOutputVerifyParams {
                rule_spec: &verify_spec,
                effect_mode,
            })
            .map_err(|err| FirewallSubstituteControlError::InvalidRuleProjection(Box::new(err)))?;

        let stored = StoredFirewallHostRule {
            rule_spec: payload.rule_spec,
            applied_status: params.applied_status,
            effective_port_range: payload.effective_port_range,
            effective_interface_target: payload.effective_interface_target,
            port_mapping_status: params.port_mapping_status,
            settled_fencing_token: params.settled_fencing_token,
        };
        let snapshot = project_rule_snapshot(&stored);
        let mut guard = lock_state(&self.shared_state);
        if params.applied_status == FirewallRuleAppliedStatus::Absent {
            let _ = guard.host_rules.remove(&snapshot.rule_label);
        } else {
            let _ = guard.host_rules.insert(snapshot.rule_label.clone(), stored);
        }
        Ok(snapshot)
    }

    /// Validates platform parity and principal receipt decoding, then stages `payload.rule_spec` under `NamespacedStageKey::from_execution_key` for direct `ReclaimedLease` reconciliation.
    pub fn stage_in_flight_spec(
        &self,
        params: StageFirewallInFlightSpecParams,
        payload: StageFirewallInFlightSpecPayload,
    ) -> StageFirewallInFlightSpecReturn {
        validate_spec_platform_and_principal(self.declaration.identifier(), &payload.rule_spec)?;
        let key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
            namespace: self.store_plan_params.namespace().clone(),
            execution_key: params.execution_key,
        });
        let label = payload.rule_spec.rule_label().clone();
        let mut guard = lock_state(&self.shared_state);
        let _ = guard.staged_specs.insert(key, payload.rule_spec);
        Ok(label)
    }

    /// Projects a secret-free diagnostic snapshot carrying ordered [`FirewallSubstituteRuleSnapshot`] entries and zero raw principal, secret, or nonce bytes.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectFirewallSubstituteSnapshotParams,
        _payload: InspectFirewallSubstituteSnapshotPayload,
    ) -> FirewallSubstituteSnapshot {
        let guard = lock_state(&self.shared_state);
        let rules = match &params.rule_label_filter {
            Some(label) => guard
                .host_rules
                .get(label)
                .map(|stored| vec![project_rule_snapshot(stored)])
                .unwrap_or_default(),
            None => guard
                .host_rules
                .values()
                .map(project_rule_snapshot)
                .collect(),
        };
        let effective_state = self
            .handle_state_override
            .unwrap_or(guard.shared_active_state);
        FirewallSubstituteSnapshot {
            declaration: self.declaration.clone(),
            shared_active_state: guard.shared_active_state,
            handle_state_override: self.handle_state_override,
            effective_state,
            current_unix_millis: guard.current_unix_millis,
            staged_spec_count: guard.staged_specs.len(),
            rules,
        }
    }
}
