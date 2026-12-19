//! Bounded endpoint-batch, per-object state-entry, and synchronous [`DiscoveryPortSubstitute`] construction, inspection, and mutation implementations for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, SwarmLocatorProduct, SwarmLocatorScope,
};

use crate::declaration::{
    DiscoveryDeclaration, DiscoveryIdentifier, MAX_DISCOVERY_LOCATORS_PER_QUERY,
};

use super::interface::{
    DiscoveryBoundedEndpointBatch, DiscoveryBoundedEndpointBatchConstructorParams,
    DiscoveryBoundedEndpointBatchTryNewReturn, DiscoveryPortSubstitute,
    DiscoveryPortSubstituteConstructorParams, DiscoveryPortSubstituteError,
    DiscoveryPortSubstituteInnerState, DiscoveryPortSubstituteSnapshot,
    DiscoveryPortSubstituteSnapshotReturn, DiscoveryPortSubstituteStateParams,
    DiscoveryPortSubstituteTryNewReturn, DiscoverySubstituteMutationReturn,
    DiscoverySubstituteObjectEntry, DiscoverySubstituteObjectEntryConstructorParams,
    DiscoverySubstituteObjectEntryTryNewReturn, DiscoverySubstituteServiceState,
    DiscoverySubstituteStateSummary, EmptyDiscoverySubstituteObjectEntryParams,
    EnqueueDiscoverySubstituteStepsParams, MAX_SUBSTITUTE_SCRIPTED_STEPS,
    MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT, MAX_SUBSTITUTE_TRACKED_OBJECTS,
    PairEndpointBatchParams, SetDiscoverySubstituteStateParams, SingleEndpointBatchParams,
    SinglePeerDiscoverySubstituteObjectEntryParams, UpsertDiscoverySubstituteObjectParams,
};

impl DiscoveryBoundedEndpointBatch {
    /// Validates and constructs a non-empty bounded [`DiscoveryBoundedEndpointBatch`] (`1..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`).
    pub fn try_new(
        params: DiscoveryBoundedEndpointBatchConstructorParams,
    ) -> DiscoveryBoundedEndpointBatchTryNewReturn {
        if params.endpoints.is_empty() {
            return Err(DiscoveryPortSubstituteError::EmptyEndpointBatch);
        }
        if params.endpoints.len() > MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT {
            return Err(DiscoveryPortSubstituteError::TooManyEndpointsInBatch {
                actual_count: params.endpoints.len(),
                max_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT,
            });
        }
        Ok(Self {
            endpoints: params.endpoints,
        })
    }

    /// Infallibly constructs a single-endpoint [`DiscoveryBoundedEndpointBatch`].
    #[must_use]
    pub fn from_single(params: SingleEndpointBatchParams) -> Self {
        Self {
            endpoints: vec![params.endpoint],
        }
    }

    /// Infallibly constructs a two-endpoint [`DiscoveryBoundedEndpointBatch`].
    #[must_use]
    pub fn from_pair(params: PairEndpointBatchParams) -> Self {
        Self {
            endpoints: vec![params.primary, params.secondary],
        }
    }

    /// Borrows the ordered [`CandidatePeerEndpoint`] observations held in this batch.
    #[must_use]
    pub fn endpoints(&self) -> &[CandidatePeerEndpoint] {
        &self.endpoints
    }

    /// Returns the non-zero endpoint count (`1..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Always returns `false` because [`DiscoveryBoundedEndpointBatch`] is non-empty by construction.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

impl DiscoverySubstituteObjectEntry {
    /// Validates and constructs a per-object tracked state entry enforcing endpoint bounds, locator bounds, and deployment-scoped `BS20` locators.
    pub fn try_new(
        params: DiscoverySubstituteObjectEntryConstructorParams,
    ) -> DiscoverySubstituteObjectEntryTryNewReturn {
        if params.endpoints.len() > MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT {
            return Err(DiscoveryPortSubstituteError::TooManyEndpointsInBatch {
                actual_count: params.endpoints.len(),
                max_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT,
            });
        }
        if params.chain_deployment_locators.len() > MAX_DISCOVERY_LOCATORS_PER_QUERY {
            return Err(
                DiscoveryPortSubstituteError::TooManyChainDeploymentLocators {
                    actual_count: params.chain_deployment_locators.len(),
                    max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY,
                },
            );
        }
        for locator in &params.chain_deployment_locators {
            let form = locator.form();
            if form.scope() == SwarmLocatorScope::RootOnly {
                return Err(
                    DiscoveryPortSubstituteError::RootOnlyChainDeploymentLocator {
                        offending_form: form,
                    },
                );
            }
        }
        Ok(Self {
            endpoints: params.endpoints,
            chain_deployment_locators: params.chain_deployment_locators,
        })
    }

    /// Infallibly constructs an empty [`DiscoverySubstituteObjectEntry`].
    #[must_use]
    pub const fn empty(_params: EmptyDiscoverySubstituteObjectEntryParams) -> Self {
        Self {
            endpoints: Vec::new(),
            chain_deployment_locators: Vec::new(),
        }
    }

    /// Infallibly constructs a single-peer [`DiscoverySubstituteObjectEntry`] with empty `chain_deployment_locators`.
    #[must_use]
    pub fn from_single_peer(params: SinglePeerDiscoverySubstituteObjectEntryParams) -> Self {
        Self {
            endpoints: vec![params.endpoint],
            chain_deployment_locators: Vec::new(),
        }
    }

    /// Borrows the ordered seeded [`CandidatePeerEndpoint`] observations for this object.
    #[must_use]
    pub fn endpoints(&self) -> &[CandidatePeerEndpoint] {
        &self.endpoints
    }

    /// Borrows the optional deployment-scoped `BS20` `Deployment.locators` [`SwarmLocatorProduct`] hints for this object.
    #[must_use]
    pub fn chain_deployment_locators(&self) -> &[SwarmLocatorProduct] {
        &self.chain_deployment_locators
    }
}

pub(super) fn upsert_object_entry_locked(
    guard: &mut DiscoveryPortSubstituteInnerState,
    object_root: MerkleRoot,
    entry: DiscoverySubstituteObjectEntry,
) {
    if !guard.tracked_objects.contains_key(&object_root) {
        if guard.tracked_objects.len() >= MAX_SUBSTITUTE_TRACKED_OBJECTS
            && let Some(oldest_root) = guard.tracked_object_order.pop_front()
        {
            guard.tracked_objects.remove(&oldest_root);
        }
        guard.tracked_object_order.push_back(object_root);
    }
    guard.tracked_objects.insert(object_root, entry);
}

fn summary_from_locked(
    member: DiscoveryIdentifier,
    guard: &DiscoveryPortSubstituteInnerState,
) -> DiscoverySubstituteStateSummary {
    DiscoverySubstituteStateSummary {
        member,
        active_mode: guard.active_state.mode(),
        tracked_object_count: guard.tracked_objects.len(),
        pending_scripted_steps: guard.scripted_steps.len(),
    }
}

impl DiscoveryPortSubstitute {
    /// Infallibly initializes a [`DiscoveryPortSubstitute`] in `params.initial_state` with empty tracked-object, scripted-step, and audit-record collections.
    #[must_use]
    pub fn new_in_state(params: DiscoveryPortSubstituteStateParams) -> Self {
        Self {
            declaration: params.declaration,
            state: Mutex::new(DiscoveryPortSubstituteInnerState {
                active_state: params.initial_state,
                tracked_objects: BTreeMap::new(),
                tracked_object_order: VecDeque::new(),
                scripted_steps: VecDeque::new(),
                total_invocation_count: 0_u64,
                recorded_invocations: VecDeque::new(),
            }),
        }
    }

    /// Validates initial object-table and scripted-step capacity bounds before constructing a [`DiscoveryPortSubstitute`].
    pub fn try_new(
        params: DiscoveryPortSubstituteConstructorParams,
    ) -> DiscoveryPortSubstituteTryNewReturn {
        if params.initial_objects.len() > MAX_SUBSTITUTE_TRACKED_OBJECTS {
            return Err(DiscoveryPortSubstituteError::TooManyTrackedObjects {
                actual_count: params.initial_objects.len(),
                max_count: MAX_SUBSTITUTE_TRACKED_OBJECTS,
            });
        }
        if params.scripted_steps.len() > MAX_SUBSTITUTE_SCRIPTED_STEPS {
            return Err(DiscoveryPortSubstituteError::TooManyScriptedSteps {
                requested_total: params.scripted_steps.len(),
                max_count: MAX_SUBSTITUTE_SCRIPTED_STEPS,
            });
        }
        let tracked_object_order: VecDeque<MerkleRoot> =
            params.initial_objects.keys().copied().collect();
        let scripted_steps: VecDeque<_> = params.scripted_steps.into_iter().collect();
        Ok(Self {
            declaration: params.declaration,
            state: Mutex::new(DiscoveryPortSubstituteInnerState {
                active_state: params.initial_state,
                tracked_objects: params.initial_objects,
                tracked_object_order,
                scripted_steps,
                total_invocation_count: 0_u64,
                recorded_invocations: VecDeque::new(),
            }),
        })
    }

    /// Borrows this substitute's immutable [`DiscoveryDeclaration`] without locking.
    #[must_use]
    pub const fn declaration(&self) -> &DiscoveryDeclaration {
        &self.declaration
    }

    /// Returns this substitute's immutable real [`DiscoveryIdentifier`] without locking.
    #[must_use]
    pub const fn identifier(&self) -> DiscoveryIdentifier {
        self.declaration.identifier()
    }

    /// Captures a point-in-time cloned [`DiscoveryPortSubstituteSnapshot`] inside a synchronous lock block.
    pub fn snapshot(&self) -> DiscoveryPortSubstituteSnapshotReturn {
        let member = self.identifier();
        let Ok(guard) = self.state.lock() else {
            return Err(DiscoveryPortSubstituteError::StateLockPoisoned { member });
        };
        Ok(DiscoveryPortSubstituteSnapshot {
            member,
            active_state: guard.active_state.clone(),
            tracked_object_count: guard.tracked_objects.len(),
            pending_scripted_steps: guard.scripted_steps.len(),
            total_invocation_count: guard.total_invocation_count,
            recorded_invocations: guard.recorded_invocations.iter().cloned().collect(),
        })
    }

    /// Synchronously replaces `active_state` and returns a compact [`DiscoverySubstituteStateSummary`].
    pub fn set_service_state(
        &self,
        params: SetDiscoverySubstituteStateParams,
    ) -> DiscoverySubstituteMutationReturn {
        let member = self.identifier();
        let Ok(mut guard) = self.state.lock() else {
            return Err(DiscoveryPortSubstituteError::StateLockPoisoned { member });
        };
        guard.active_state = params.state;
        Ok(summary_from_locked(member, &guard))
    }

    /// Synchronously appends scripted per-call transitions if the resulting queue length stays within `MAX_SUBSTITUTE_SCRIPTED_STEPS`.
    pub fn enqueue_scripted_steps(
        &self,
        params: EnqueueDiscoverySubstituteStepsParams,
    ) -> DiscoverySubstituteMutationReturn {
        let member = self.identifier();
        let Ok(mut guard) = self.state.lock() else {
            return Err(DiscoveryPortSubstituteError::StateLockPoisoned { member });
        };
        let Some(requested_total) = guard.scripted_steps.len().checked_add(params.steps.len())
        else {
            return Err(DiscoveryPortSubstituteError::TooManyScriptedSteps {
                requested_total: usize::MAX,
                max_count: MAX_SUBSTITUTE_SCRIPTED_STEPS,
            });
        };
        if requested_total > MAX_SUBSTITUTE_SCRIPTED_STEPS {
            return Err(DiscoveryPortSubstituteError::TooManyScriptedSteps {
                requested_total,
                max_count: MAX_SUBSTITUTE_SCRIPTED_STEPS,
            });
        }
        guard.scripted_steps.extend(params.steps);
        Ok(summary_from_locked(member, &guard))
    }

    /// Synchronously upserts a tracked swarm object entry with FIFO oldest-object eviction at `MAX_SUBSTITUTE_TRACKED_OBJECTS`.
    pub fn upsert_object_entry(
        &self,
        params: UpsertDiscoverySubstituteObjectParams,
    ) -> DiscoverySubstituteMutationReturn {
        let member = self.identifier();
        let Ok(mut guard) = self.state.lock() else {
            return Err(DiscoveryPortSubstituteError::StateLockPoisoned { member });
        };
        upsert_object_entry_locked(&mut guard, params.object_root, params.entry);
        Ok(summary_from_locked(member, &guard))
    }

    /// Synchronously clears tracked objects, scripted steps, and audit records while resetting `active_state` to `Available`.
    pub fn clear_recorded_state(&self) -> DiscoverySubstituteMutationReturn {
        let member = self.identifier();
        let Ok(mut guard) = self.state.lock() else {
            return Err(DiscoveryPortSubstituteError::StateLockPoisoned { member });
        };
        guard.active_state = DiscoverySubstituteServiceState::Available;
        guard.tracked_objects.clear();
        guard.tracked_object_order.clear();
        guard.scripted_steps.clear();
        guard.total_invocation_count = 0_u64;
        guard.recorded_invocations.clear();
        Ok(summary_from_locked(member, &guard))
    }
}
