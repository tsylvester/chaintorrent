//! Constructors, accessors, state mutations, conversions, and deterministic contract-bundle wiring for [`super::PlatformPathsPortSubstitute`].

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;
use std::sync::{Arc, Mutex, MutexGuard};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::call::{PlatformPathsRegisteredMember, ValidatedPlatformPathsRegisteredMemberParams};
use crate::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsCallBounds, PlatformPathsIdentifier,
    PlatformPathsMemberDeclaration, PrincipalPermissionScope, StoreRootKind,
    StoreRootPathByteLimit, ValidatedPlatformPathsMemberDeclarationParams,
};
use crate::port::IPlatformPathsPort;

use super::interface_contract::PlatformPathsPortContractDeps;
use super::interface_identifiers::{
    MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES, PlatformPathsOuterRefusalScenario,
    PlatformPathsSubstituteError, PlatformPathsSubstituteLayoutProfile,
    PlatformPathsSubstituteServiceState,
};
use super::interface_substitute::{
    InternalSubstituteUnitReturn, PlatformPathsPortSubstitute,
    PlatformPathsPortSubstituteConstructorParams, PlatformPathsPortSubstituteReturn,
    PlatformPathsRepointedRootOverrideMap, PlatformPathsSubstituteStateSnapshot,
    SetRepointedStoreRootsParams, SetRepointedStoreRootsReturn, SubstituteContractDepsParams,
    SubstituteContractDepsReturn, SubstituteMutableState,
    ValidatedPlatformPathsPortSubstituteParams,
};

fn validate_repointed_overrides(
    overrides: &PlatformPathsRepointedRootOverrideMap,
) -> InternalSubstituteUnitReturn {
    for (&store_root, path) in overrides {
        if path.len() > MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES {
            return Err(
                PlatformPathsSubstituteError::RepointedPathOverrideExceedsCeiling {
                    store_root,
                    actual_bytes: path.len(),
                    max_bytes: MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES,
                },
            );
        }
    }
    Ok(())
}

impl PlatformPathsPortSubstitute {
    pub(super) fn lock_state(&self) -> MutexGuard<'_, SubstituteMutableState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Constructs a stateful [`PlatformPathsPortSubstitute`] infallibly from pre-validated syntax-aligned parameters.
    #[must_use]
    pub fn from_validated(params: ValidatedPlatformPathsPortSubstituteParams) -> Self {
        let layout_profile = params
            .layout_selection
            .resolve_for_syntax(params.declaration.path_syntax());
        Self {
            declaration: params.declaration,
            call_bounds: params.call_bounds,
            layout_profile,
            state: Mutex::new(SubstituteMutableState {
                service_state: params.initial_service_state,
                repointed_store_roots: BTreeMap::new(),
                total_discover_invocations: 0_u64,
                total_host_lookup_attempts: 0_u64,
                recorded_calls: VecDeque::new(),
            }),
        }
    }

    /// Validates path-syntax alignment and bounded repointed path overrides before constructing [`PlatformPathsPortSubstitute`].
    pub fn try_new(
        params: PlatformPathsPortSubstituteConstructorParams,
    ) -> PlatformPathsPortSubstituteReturn {
        let declared_path_syntax = params.declaration.path_syntax();
        let profile_path_syntax = params.layout_profile.path_syntax();
        if declared_path_syntax != profile_path_syntax {
            return Err(
                PlatformPathsSubstituteError::LayoutProfilePathSyntaxMismatch {
                    declared_path_syntax,
                    profile_path_syntax,
                },
            );
        }
        validate_repointed_overrides(&params.initial_repointed_store_roots)?;
        Ok(Self {
            declaration: params.declaration,
            call_bounds: params.call_bounds,
            layout_profile: params.layout_profile,
            state: Mutex::new(SubstituteMutableState {
                service_state: params.initial_service_state,
                repointed_store_roots: params.initial_repointed_store_roots,
                total_discover_invocations: 0_u64,
                total_host_lookup_attempts: 0_u64,
                recorded_calls: VecDeque::new(),
            }),
        })
    }

    /// Wires a complete deterministic [`PlatformPathsPortContractDeps`] bundle for any member and layout profile without matching on [`PlatformPathsIdentifier`].
    pub fn try_contract_deps_for_profile(
        params: SubstituteContractDepsParams,
    ) -> SubstituteContractDepsReturn {
        if params.call_bounds.max_retry_attempts() == 0_u8 {
            return Err(PlatformPathsSubstituteError::ZeroRetryBudgetForTransientRecoveryContract);
        }
        let Some(&first_retryable_class) = params
            .call_bounds
            .retryable_transient_failures()
            .iter()
            .next()
        else {
            return Err(PlatformPathsSubstituteError::ZeroRetryBudgetForTransientRecoveryContract);
        };

        let path_syntax = params.layout_profile.path_syntax();
        let declaration = PlatformPathsMemberDeclaration::from_validated(
            ValidatedPlatformPathsMemberDeclarationParams {
                member: params.member,
                path_syntax,
                primary_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                additional_principal_forms: PrincipalIdFormDescriptor::ALL.into_iter().collect(),
                primary_architecture: HostArchitectureIdentifier::X86_64,
                additional_architectures: HostArchitectureIdentifier::ALL.into_iter().collect(),
                primary_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                additional_permission_scopes: PrincipalPermissionScope::ALL.into_iter().collect(),
                max_supported_path_bytes: StoreRootPathByteLimit::max_limit(),
                primary_execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                additional_execution_scopes: ExecutionIdempotencyScopeKind::ALL
                    .into_iter()
                    .collect(),
                retryable_transient_failures: params
                    .call_bounds
                    .retryable_transient_failures()
                    .clone(),
            },
        );

        let build_fixture =
            |initial_service_state: PlatformPathsSubstituteServiceState,
             initial_repointed_store_roots: PlatformPathsRepointedRootOverrideMap|
             -> PlatformPathsPortSubstituteReturn {
                Self::try_new(PlatformPathsPortSubstituteConstructorParams {
                    declaration: declaration.clone(),
                    call_bounds: params.call_bounds.clone(),
                    layout_profile: params.layout_profile,
                    initial_service_state,
                    initial_repointed_store_roots,
                })
            };

        let healthy_member = build_fixture(
            PlatformPathsSubstituteServiceState::Healthy,
            BTreeMap::new(),
        )?
        .into_registered_member();

        let coinciding_overrides = match path_syntax {
            PathSyntaxKind::PosixAbsolute => BTreeMap::from([
                (
                    StoreRootKind::Config,
                    "/var/lib/chaintorrent/shared_root".to_owned(),
                ),
                (
                    StoreRootKind::PlaintextCas,
                    "/var/lib/chaintorrent/shared_root/cas".to_owned(),
                ),
            ]),
            PathSyntaxKind::WindowsAbsolute => BTreeMap::from([
                (
                    StoreRootKind::Config,
                    "C:\\ChainTorrent\\SharedRoot".to_owned(),
                ),
                (
                    StoreRootKind::PlaintextCas,
                    "c:\\chaintorrent\\sharedroot\\cas".to_owned(),
                ),
            ]),
        };

        let mut refusal_fixtures = BTreeMap::new();
        for scenario in PlatformPathsOuterRefusalScenario::ALL {
            let (state, overrides) = match scenario {
                PlatformPathsOuterRefusalScenario::HostPlatformUnsupported => (
                    PlatformPathsSubstituteServiceState::HostPlatformUnsupported,
                    BTreeMap::new(),
                ),
                PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible => (
                    PlatformPathsSubstituteServiceState::PrincipalProfileInaccessible,
                    BTreeMap::new(),
                ),
                PlatformPathsOuterRefusalScenario::HostEnvironmentRootInvalid => (
                    PlatformPathsSubstituteServiceState::HostEnvironmentRootInvalid {
                        store_root: StoreRootKind::Config,
                    },
                    BTreeMap::new(),
                ),
                PlatformPathsOuterRefusalScenario::CoincidingOrMalformedHostRoots => (
                    PlatformPathsSubstituteServiceState::Healthy,
                    coinciding_overrides.clone(),
                ),
                PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed => (
                    PlatformPathsSubstituteServiceState::DiscoveryDeadlineElapsed,
                    BTreeMap::new(),
                ),
                PlatformPathsOuterRefusalScenario::OsDirectoryApiUnavailable => (
                    PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable,
                    BTreeMap::new(),
                ),
            };
            refusal_fixtures.insert(scenario, build_fixture(state, overrides)?.into_port_arc());
        }

        let transient_recovery_port = build_fixture(
            PlatformPathsSubstituteServiceState::TransientFailures {
                failure_class: first_retryable_class,
                remaining_failures: NonZeroU8::MIN,
            },
            BTreeMap::new(),
        )?
        .into_port_arc();

        Ok(PlatformPathsPortContractDeps {
            healthy_member,
            refusal_fixtures,
            transient_recovery_port: Some(transient_recovery_port),
        })
    }

    /// Returns the declared [`PlatformPathsIdentifier`] of this substitute.
    #[must_use]
    pub const fn member(&self) -> PlatformPathsIdentifier {
        self.declaration.member()
    }

    /// Borrows the static [`PlatformPathsMemberDeclaration`] of this substitute.
    #[must_use]
    pub const fn declaration(&self) -> &PlatformPathsMemberDeclaration {
        &self.declaration
    }

    /// Borrows the operational [`PlatformPathsCallBounds`] of this substitute.
    #[must_use]
    pub const fn call_bounds(&self) -> &PlatformPathsCallBounds {
        &self.call_bounds
    }

    /// Returns the syntax-aligned [`PlatformPathsSubstituteLayoutProfile`] of this substitute.
    #[must_use]
    pub const fn layout_profile(&self) -> PlatformPathsSubstituteLayoutProfile {
        self.layout_profile
    }

    /// Coerces this owned substitute into a dynamically dispatchable `Arc<dyn IPlatformPathsPort>` without `as` casts.
    #[must_use]
    pub fn into_port_arc(self) -> Arc<dyn IPlatformPathsPort> {
        let port: Arc<dyn IPlatformPathsPort> = Arc::new(self);
        port
    }

    /// Registers this owned substitute paired with its declaration via [`PlatformPathsRegisteredMember::from_validated`].
    #[must_use]
    pub fn into_registered_member(self) -> PlatformPathsRegisteredMember {
        let declaration = self.declaration.clone();
        let port = self.into_port_arc();
        PlatformPathsRegisteredMember::from_validated(
            ValidatedPlatformPathsRegisteredMemberParams { declaration, port },
        )
    }

    /// Projects an owned [`PlatformPathsSubstituteStateSnapshot`] of current state, overrides, counters, and bounded call history.
    #[must_use]
    pub fn snapshot(&self) -> PlatformPathsSubstituteStateSnapshot {
        let guard = self.lock_state();
        PlatformPathsSubstituteStateSnapshot {
            service_state: guard.service_state,
            repointed_store_roots: guard.repointed_store_roots.clone(),
            total_discover_invocations: guard.total_discover_invocations,
            total_host_lookup_attempts: guard.total_host_lookup_attempts,
            recorded_calls: guard.recorded_calls.iter().cloned().collect(),
        }
    }

    /// Atomically transitions `service_state` to `next_state` and returns the prior [`PlatformPathsSubstituteServiceState`].
    #[must_use]
    pub fn transition_service_state(
        &self,
        next_state: PlatformPathsSubstituteServiceState,
    ) -> PlatformPathsSubstituteServiceState {
        let mut guard = self.lock_state();
        std::mem::replace(&mut guard.service_state, next_state)
    }

    /// Validates all entries in `params.repointed_store_roots` against [`MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES`], swapping the override map atomically on success and returning the prior map.
    pub fn set_repointed_store_roots(
        &self,
        params: SetRepointedStoreRootsParams,
    ) -> SetRepointedStoreRootsReturn {
        validate_repointed_overrides(&params.repointed_store_roots)?;
        let mut guard = self.lock_state();
        Ok(std::mem::replace(
            &mut guard.repointed_store_roots,
            params.repointed_store_roots,
        ))
    }

    /// Empties `recorded_calls`, resets invocation and host-lookup counters to `0`, and returns the number of cleared records.
    pub fn clear_recorded_calls(&self) -> usize {
        let mut guard = self.lock_state();
        let cleared = guard.recorded_calls.len();
        guard.recorded_calls.clear();
        guard.total_discover_invocations = 0_u64;
        guard.total_host_lookup_attempts = 0_u64;
        cleared
    }
}
