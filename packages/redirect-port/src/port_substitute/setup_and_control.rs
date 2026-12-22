//! Construction, state transitions, virtual clock control, baseline seeding, drift simulation, and snapshot projection for [`RedirectPortSubstitute`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStoreSubstituteState, SubstituteFromFactoryParams,
};

use crate::declaration::RedirectPriorConfigBaseline;

use super::host_transitions::{
    binding_parts_from_form_and_root, binding_parts_scope, derive_distinct_present_root,
    project_host_summary, push_binding_bytes, zero_passthrough_count,
};
use super::identifiers_and_errors::lock_state;
use super::interface::{
    AdvanceRedirectSubstituteClockParams, AdvanceRedirectSubstituteClockPayload,
    AdvanceRedirectSubstituteClockReturn, InspectRedirectSubstituteSnapshotParams,
    InspectRedirectSubstituteSnapshotPayload, RedirectPortSubstitute,
    RedirectPortSubstituteConstructorParams, RedirectPortSubstituteTryNewReturn,
    RedirectSubstituteClockAdvanced, RedirectSubstituteControlError,
    RedirectSubstituteDriftInjected, RedirectSubstituteFromFactoryParams,
    RedirectSubstituteSetupError, RedirectSubstituteSnapshot, RedirectSubstituteState,
    RedirectSubstituteStateTransitioned, SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES,
    SUBSTITUTE_REDIRECT_DRIFT_CUSTOMIZATION, SeedRedirectHostConfigParams,
    SeedRedirectHostConfigPayload, SeedRedirectHostConfigReturn, SimulateRedirectConfigDriftParams,
    SimulateRedirectConfigDriftPayload, SimulateRedirectConfigDriftReturn,
    TransitionRedirectSubstituteStateParams, TransitionRedirectSubstituteStatePayload,
};
use super::interface_substitute::{SimulatedHostConfigEntry, SubstituteHostState};

pub(super) fn validate_timestamp_and_digest_key(
    initial_unix_millis: u64,
    digest_key: &SecretWrapper,
) -> Result<NonZeroU64, RedirectSubstituteSetupError> {
    if initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(RedirectSubstituteSetupError::ZeroInitialTimestamp);
    }
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(RedirectSubstituteSetupError::ZeroInitialTimestamp);
    };
    let actual_form = digest_key.form_descriptor();
    let expected_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES,
    };
    if actual_form != expected_form {
        return Err(RedirectSubstituteSetupError::InvalidDigestKeyForm { actual_form });
    }
    let non_zero_acc = digest_key
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if non_zero_acc == 0_u8 {
        return Err(RedirectSubstituteSetupError::AllZeroDigestKeyMaterial);
    }
    Ok(nonzero_ts)
}

pub(super) fn new_empty_host_state(
    initial_state: RedirectSubstituteState,
    initial_unix_millis: u64,
) -> SubstituteHostState {
    SubstituteHostState {
        active_state: initial_state,
        current_unix_millis: initial_unix_millis,
        host_configs: BTreeMap::new(),
        host_executions: BTreeMap::new(),
        pending_reclaimed_contexts: BTreeMap::new(),
    }
}

impl RedirectPortSubstitute {
    /// Validates `initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, a non-zero `32`-byte `DerivedKeyMaterial` digest key, and a registered `store_member`, then initializes an empty stateful substitute.
    pub fn try_new(
        params: RedirectPortSubstituteConstructorParams,
    ) -> RedirectPortSubstituteTryNewReturn {
        let nonzero_ts =
            validate_timestamp_and_digest_key(params.initial_unix_millis, &params.digest_key)?;
        if !params
            .idempotency_store
            .members
            .contains_key(&params.store_member)
        {
            return Err(RedirectSubstituteSetupError::UnregisteredStoreMember {
                store_member: params.store_member,
            });
        }
        Ok(Self {
            declaration: params.declaration,
            digest_key: params.digest_key,
            idempotency_store: params.idempotency_store,
            store_member: params.store_member,
            store_plan_params: params.store_plan_params,
            backing_store_substitute: params.backing_store_substitute,
            shared_state: Arc::new(Mutex::new(new_empty_host_state(
                params.initial_state,
                nonzero_ts.get(),
            ))),
        })
    }

    /// Constructs a fresh isolated stateful substitute infallibly from an already-validated [`super::RedirectPortSubstituteSubjectFactory`] paired with a fresh [`IdempotencyStorePortSubstitute`].
    #[must_use]
    pub fn from_subject_factory(params: RedirectSubstituteFromFactoryParams) -> Self {
        let store_declaration = params.factory.store_factory.declaration().clone();
        let store_member = store_declaration.identifier();
        let store_sub =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: params.factory.store_factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: params.initial_unix_millis,
                confined_namespace: None,
            });
        let idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_member,
                IdempotencyStoreRegisteredMember {
                    declaration: store_declaration,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };
        Self {
            declaration: params.factory.declaration,
            digest_key: params.factory.digest_key,
            idempotency_store,
            store_member,
            store_plan_params: params.factory.store_plan_params,
            backing_store_substitute: Some(store_sub),
            shared_state: Arc::new(Mutex::new(new_empty_host_state(
                params.initial_state,
                params.initial_unix_millis.get(),
            ))),
        }
    }

    /// Transitions the explicit outer-edge refusal, drift, crash, or healthy operational state atomically under the single state mutex.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionRedirectSubstituteStateParams,
        _payload: TransitionRedirectSubstituteStatePayload,
    ) -> RedirectSubstituteStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        RedirectSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances the deterministic virtual clock (and any attached [`IdempotencyStorePortSubstitute`]) atomically via `u64::checked_add` without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceRedirectSubstituteClockParams,
        _payload: AdvanceRedirectSubstituteClockPayload,
    ) -> AdvanceRedirectSubstituteClockReturn {
        let (previous_unix_millis, next_unix_millis) = {
            let guard = lock_state(&self.shared_state);
            let prev = guard.current_unix_millis;
            let Some(next) = prev.checked_add(params.delta_millis) else {
                return Err(RedirectSubstituteControlError::VirtualClockOverflow {
                    current_unix_millis: prev,
                    delta_millis: params.delta_millis,
                });
            };
            (prev, next)
        };

        if let Some(store_sub) = &self.backing_store_substitute {
            let _ = store_sub
                .advance_virtual_clock(
                    AdvanceSubstituteClockParams {
                        delta_millis: params.delta_millis,
                    },
                    AdvanceSubstituteClockPayload,
                )
                .map_err(RedirectSubstituteControlError::StoreClockControl)?;
        }

        let mut guard = lock_state(&self.shared_state);
        guard.current_unix_millis = next_unix_millis;
        Ok(RedirectSubstituteClockAdvanced {
            previous_unix_millis,
            current_unix_millis: next_unix_millis,
        })
    }

    /// Validates scope alignment and borrowed product receipts, then seeds a simulated `PriorAbsent` or `PriorPresent` host configuration baseline.
    pub fn seed_host_config(
        &self,
        params: SeedRedirectHostConfigParams,
        payload: SeedRedirectHostConfigPayload,
    ) -> SeedRedirectHostConfigReturn {
        let binding_scope = params.scoped_binding_form.scope();
        if binding_scope != params.scope {
            return Err(RedirectSubstituteControlError::TargetScopeMismatch {
                target_scope: params.scope,
                binding_scope,
            });
        }
        let dir_root = payload
            .scoped_binding
            .verify_receipt(params.scoped_binding_form)
            .map_err(|err| RedirectSubstituteControlError::HostConfigReceipt(Box::new(err)))?;
        let prior_root = payload
            .prior_baseline
            .verify_receipt(params.prior_config_root_form)
            .map_err(|err| RedirectSubstituteControlError::HostConfigReceipt(Box::new(err)))?;
        let target_binding = binding_parts_from_form_and_root(params.scoped_binding_form, dir_root)
            .map_err(|err| RedirectSubstituteControlError::HostConfigReceipt(Box::new(err)))?;

        let entry = match (payload.prior_baseline, prior_root) {
            (RedirectPriorConfigBaseline::PriorAbsent { .. }, _) => SimulatedHostConfigEntry {
                present: false,
                current_config_root: None,
                preserved_passthrough_count: zero_passthrough_count(),
                active_lifecycle_state: None,
                active_loopback_port: None,
                drifted_externally: false,
            },
            (
                RedirectPriorConfigBaseline::PriorPresent {
                    preserved_passthrough_count,
                    ..
                },
                Some(root),
            ) => SimulatedHostConfigEntry {
                present: true,
                current_config_root: Some(root),
                preserved_passthrough_count,
                active_lifecycle_state: None,
                active_loopback_port: None,
                drifted_externally: false,
            },
            (RedirectPriorConfigBaseline::PriorPresent { .. }, None) => {
                return Err(RedirectSubstituteControlError::HostConfigReceipt(Box::new(
                    crate::declaration::RedirectDeclarationError::MerkleCommitment(
                        protocol_products::merkle_commitment::MerkleCommitmentError::ViewDoesNotMatchForm,
                    ),
                )));
            }
        };

        let summary = project_host_summary(target_binding, &entry);
        let mut guard = lock_state(&self.shared_state);
        let _ = guard.host_configs.insert(target_binding, entry);
        Ok(summary)
    }

    /// Validates scope alignment and binding receipt, derives a deterministic distinct non-zero drifted `MerkleRootProduct`, and marks `drifted_externally = true`.
    pub fn simulate_config_drift(
        &self,
        params: SimulateRedirectConfigDriftParams,
        payload: SimulateRedirectConfigDriftPayload,
    ) -> SimulateRedirectConfigDriftReturn {
        let binding_scope = params.scoped_binding_form.scope();
        if binding_scope != params.scope {
            return Err(RedirectSubstituteControlError::TargetScopeMismatch {
                target_scope: params.scope,
                binding_scope,
            });
        }
        let dir_root = payload
            .scoped_binding
            .verify_receipt(params.scoped_binding_form)
            .map_err(|err| RedirectSubstituteControlError::HostConfigReceipt(Box::new(err)))?;
        let target_binding = binding_parts_from_form_and_root(params.scoped_binding_form, dir_root)
            .map_err(|err| RedirectSubstituteControlError::HostConfigReceipt(Box::new(err)))?;

        let mut guard = lock_state(&self.shared_state);
        let existing_root = guard
            .host_configs
            .get(&target_binding)
            .and_then(|entry| entry.current_config_root);
        let mut context = Vec::with_capacity(192);
        push_binding_bytes(&mut context, target_binding);
        match existing_root {
            None => context.push(0_u8),
            Some(root) => {
                context.push(1_u8);
                context.extend_from_slice(root.as_bytes());
            }
        }
        context.extend_from_slice(&params.drift_seed);

        let (drifted_root, drifted_product) = derive_distinct_present_root(
            &self.digest_key,
            SUBSTITUTE_REDIRECT_DRIFT_CUSTOMIZATION,
            &context,
            params.drifted_root_form,
            existing_root,
        )
        .map_err(|err| RedirectSubstituteControlError::HostConfigReceipt(Box::new(err)))?;

        let (preserved_count, active_lifecycle, active_port) =
            match guard.host_configs.get(&target_binding) {
                Some(entry) => (
                    payload
                        .replacement_passthrough_count
                        .unwrap_or(entry.preserved_passthrough_count),
                    entry.active_lifecycle_state,
                    entry.active_loopback_port,
                ),
                None => (
                    payload
                        .replacement_passthrough_count
                        .unwrap_or_else(zero_passthrough_count),
                    None,
                    None,
                ),
            };

        let updated = SimulatedHostConfigEntry {
            present: true,
            current_config_root: Some(drifted_root),
            preserved_passthrough_count: preserved_count,
            active_lifecycle_state: active_lifecycle,
            active_loopback_port: active_port,
            drifted_externally: true,
        };
        let summary = project_host_summary(target_binding, &updated);
        let _ = guard.host_configs.insert(target_binding, updated);
        Ok(RedirectSubstituteDriftInjected {
            target_binding,
            drifted_config_root: drifted_product,
            summary,
        })
    }

    /// Projects a secret-free diagnostic snapshot of simulated host configurations (in deterministic `Ord` order) and execution counters.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectRedirectSubstituteSnapshotParams,
        _payload: InspectRedirectSubstituteSnapshotPayload,
    ) -> RedirectSubstituteSnapshot {
        let guard = lock_state(&self.shared_state);
        let host_configs = guard
            .host_configs
            .iter()
            .filter(|&(&binding, _)| match params.scope_filter {
                None => true,
                Some(target_scope) => binding_parts_scope(binding) == target_scope,
            })
            .map(|(&binding, entry)| project_host_summary(binding, entry))
            .collect();
        RedirectSubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state: guard.active_state,
            current_unix_millis: guard.current_unix_millis,
            host_configs,
            recorded_execution_count: guard.host_executions.len(),
            reclaimed_context_count: guard.pending_reclaimed_contexts.len(),
        }
    }
}
