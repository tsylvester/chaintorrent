//! Substitute construction, authority scoping, state transitions, and challenge-simulation control methods for [`super::SeedHostPortSubstitute`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreDeclarationError,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    LeaseDurationBounds, LeaseDurationBoundsConstructorParams, MAX_INPUT_FINGERPRINT_SLOTS,
    MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS, MAX_SCAN_BATCH_RECORDS,
    MAX_SINGLE_USE_CUSTODY_SLOTS, MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, RetentionAndLeasePolicy,
    RetentionBounds, RetentionBoundsConstructorParams, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParams,
    IdempotencyStoreSubstituteState, InspectSubstituteSnapshotParams,
    InspectSubstituteSnapshotPayload, ScopeSubstituteNamespaceParams,
    ScopeSubstituteNamespacePayload, SubstituteFromFactoryParams,
};

use crate::declaration::SeedHostDeclaration;

use super::identifiers_and_errors::lock_state;
use super::interface::{
    ChallengeSimulationConfigured, ChallengeSimulationTarget, ConfigureChallengeSimulationParams,
    ConfigureChallengeSimulationPayload, ConfigureChallengeSimulationReturn,
    ReadSubstituteDeclarationParams, ReadSubstituteDeclarationPayload,
    SUBSTITUTE_DIGEST_SECRET_BYTES, SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX,
    ScopeSubstituteAuthorityParams, ScopeSubstituteAuthorityPayload,
    ScopeSubstituteAuthorityReturn, SeedHostChallengeSimulationMode, SeedHostPortSubstitute,
    SeedHostPortSubstituteConstructorParams, SeedHostPortSubstituteTryNewReturn,
    SeedHostStateTransitioned, SeedHostSubstituteControlError, SeedHostSubstituteFromHarnessParams,
    SeedHostSubstituteSetupError, SeedHostSubstituteState, TransitionSeedHostStateParams,
    TransitionSeedHostStatePayload,
};
use super::interface_substitute::SubstituteCustodyState;

pub(super) fn build_default_store_declaration()
-> Result<IdempotencyStoreDeclaration, IdempotencyStoreDeclarationError> {
    let lease_duration_bounds =
        LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        })?;
    let retention_bounds = RetentionBounds::try_new(RetentionBoundsConstructorParams {
        min_millis: MIN_RETENTION_DURATION_MILLIS,
        max_millis: MAX_RETENTION_DURATION_MILLIS,
    })?;
    IdempotencyStoreDeclaration::try_new(IdempotencyStoreDeclarationConstructorParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        supported_tables: BTreeSet::from([
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            IdempotencyRecordTableKind::SagaRuns,
        ]),
        supported_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
        supported_record_versions: BTreeSet::from([SettlementOutcomeRecordVersion::V1]),
        lease_duration_bounds,
        retention_bounds,
        max_fingerprint_slots: MAX_INPUT_FINGERPRINT_SLOTS,
        max_single_use_custody_slots: MAX_SINGLE_USE_CUSTODY_SLOTS,
        max_saga_compensable_stages: 64_u16,
        max_scan_batch_records: MAX_SCAN_BATCH_RECORDS,
        enforces_at_rest_secret_encryption: true,
        can_raise_post_admission_failure: true,
    })
}

pub(super) fn build_store_plan_params(
    namespace: IdempotencyNamespace,
    timing_policy: RetentionAndLeasePolicy,
) -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace,
        timing_policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

pub(super) fn build_public_multi_use_outcome_form() -> IdempotencyOutcomeRecordForm {
    let slot = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: slot,
    })
}

pub(super) fn validate_setup_inputs(
    initial_unix_millis: u64,
    digest_secret: &SecretWrapper,
) -> Result<NonZeroU64, SeedHostSubstituteSetupError> {
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(SeedHostSubstituteSetupError::ZeroInitialTimestamp);
    };
    let actual_form = digest_secret.form_descriptor();
    let expected_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: SUBSTITUTE_DIGEST_SECRET_BYTES,
    };
    if actual_form != expected_form {
        return Err(SeedHostSubstituteSetupError::InvalidDigestSecretForm { actual_form });
    }
    let non_zero_acc = digest_secret
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if non_zero_acc == 0_u8 {
        return Err(SeedHostSubstituteSetupError::AllZeroDigestSecretMaterial);
    }
    Ok(nonzero_ts)
}

fn new_empty_custody_state(
    initial_state: SeedHostSubstituteState,
    default_challenge_mode: SeedHostChallengeSimulationMode,
) -> SubstituteCustodyState {
    SubstituteCustodyState {
        active_state: initial_state,
        default_challenge_mode,
        lru_sequence: 0_u64,
        obligated_bytes: 0_u64,
        voluntary_bytes: 0_u64,
        obligated_object_count: 0_u64,
        voluntary_object_count: 0_u64,
        holdings: BTreeMap::new(),
        challenge_overrides: BTreeMap::new(),
        pending_stages: BTreeMap::new(),
        settled_outputs: BTreeMap::new(),
    }
}

impl SeedHostPortSubstitute {
    /// Validates initial virtual clock, `32`-byte `WrappingKey` digest secret, store timing policy, and optional backing store confinement, then constructs a stateful substitute.
    pub fn try_new(
        params: SeedHostPortSubstituteConstructorParams,
    ) -> SeedHostPortSubstituteTryNewReturn {
        let nonzero_ts = validate_setup_inputs(params.initial_unix_millis, &params.digest_secret)?;
        let (store_declaration, backing_store) = match params.backing_idempotency_store {
            Some(handed_store) => {
                let snap = handed_store.inspect_snapshot(
                    InspectSubstituteSnapshotParams {
                        namespace_filter: None,
                    },
                    InspectSubstituteSnapshotPayload,
                );
                let decl = snap.declaration;
                let _ = params
                    .store_timing_policy
                    .validate_against_bounds(decl.lease_duration_bounds(), decl.retention_bounds())
                    .map_err(SeedHostSubstituteSetupError::IdempotencyDeclaration)?;
                let confined = handed_store
                    .scope_to_namespace(
                        ScopeSubstituteNamespaceParams {
                            confined_namespace: params.store_namespace.clone(),
                        },
                        ScopeSubstituteNamespacePayload,
                    )
                    .map_err(SeedHostSubstituteSetupError::IdempotencyStoreControl)?;
                (decl, confined)
            }
            None => {
                let decl = build_default_store_declaration()
                    .map_err(SeedHostSubstituteSetupError::IdempotencyDeclaration)?;
                let _ = params
                    .store_timing_policy
                    .validate_against_bounds(decl.lease_duration_bounds(), decl.retention_bounds())
                    .map_err(SeedHostSubstituteSetupError::IdempotencyDeclaration)?;
                let store = IdempotencyStorePortSubstitute::try_new(
                    IdempotencyStorePortSubstituteConstructorParams {
                        declaration: decl.clone(),
                        initial_state: IdempotencyStoreSubstituteState::Healthy,
                        initial_unix_millis: nonzero_ts.get(),
                        wrapping_key: params.digest_secret.clone(),
                        confined_namespace: Some(params.store_namespace.clone()),
                    },
                )
                .map_err(SeedHostSubstituteSetupError::IdempotencyStoreSetup)?;
                (decl, store)
            }
        };

        let store_plan_params =
            build_store_plan_params(params.store_namespace, params.store_timing_policy);

        Ok(Self {
            declaration: params.declaration,
            digest_secret: params.digest_secret,
            store_declaration,
            store_plan_params,
            backing_store,
            shared_state: Arc::new(Mutex::new(new_empty_custody_state(
                params.initial_state,
                params.default_challenge_mode,
            ))),
        })
    }

    /// Constructs a fresh isolated substitute infallibly from an already-validated [`super::SeedHostSubstituteHarness`] and `NonZeroU64` timestamp.
    #[must_use]
    pub fn from_harness(params: SeedHostSubstituteFromHarnessParams) -> Self {
        let store_declaration = params.harness.store_subject_factory.declaration().clone();
        let backing_store =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: params.harness.store_subject_factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: params.initial_unix_millis,
                confined_namespace: Some(params.harness.store_namespace.clone()),
            });
        let store_plan_params = build_store_plan_params(
            params.harness.store_namespace,
            params.harness.store_timing_policy,
        );
        Self {
            declaration: params.declaration,
            digest_secret: params.harness.digest_secret,
            store_declaration,
            store_plan_params,
            backing_store,
            shared_state: Arc::new(Mutex::new(new_empty_custody_state(
                params.initial_state,
                params.default_challenge_mode,
            ))),
        }
    }

    /// Clones the handle's bound [`SeedHostDeclaration`] without acquiring any mutex.
    #[must_use]
    pub fn declaration(
        &self,
        _params: ReadSubstituteDeclarationParams,
        _payload: ReadSubstituteDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.declaration.clone()
    }

    /// Derives a holder-scoped handle sharing custody state and durable store while refusing member-identifier changes or authority-scope widening.
    pub fn scope_authority(
        &self,
        params: ScopeSubstituteAuthorityParams,
        _payload: ScopeSubstituteAuthorityPayload,
    ) -> ScopeSubstituteAuthorityReturn {
        if params.scoped_declaration.member_id() != self.declaration.member_id() {
            return Err(SeedHostSubstituteControlError::MemberIdentifierMismatch {
                expected_member_id: self.declaration.member_id(),
                requested_member_id: params.scoped_declaration.member_id(),
            });
        }
        if !self
            .declaration
            .authority_scope()
            .admits_subscope(params.scoped_declaration.authority_scope())
        {
            return Err(
                SeedHostSubstituteControlError::AuthorityScopeWideningForbidden {
                    existing_scope: Box::new(self.declaration.authority_scope().clone()),
                    requested_scope: Box::new(params.scoped_declaration.authority_scope().clone()),
                },
            );
        }
        Ok(Self {
            declaration: params.scoped_declaration,
            digest_secret: self.digest_secret.clone(),
            store_declaration: self.store_declaration.clone(),
            store_plan_params: self.store_plan_params.clone(),
            backing_store: self.backing_store.clone(),
            shared_state: Arc::clone(&self.shared_state),
        })
    }

    /// Transitions the explicit outer-edge refusal or healthy operational state atomically.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionSeedHostStateParams,
        _payload: TransitionSeedHostStatePayload,
    ) -> SeedHostStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        SeedHostStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Configures substitute-wide or per-holding deterministic Option C1 custody-challenge simulation (`SW-04`).
    pub fn configure_challenge_simulation(
        &self,
        params: ConfigureChallengeSimulationParams,
        payload: ConfigureChallengeSimulationPayload,
    ) -> ConfigureChallengeSimulationReturn {
        let scope = self.declaration.authority_scope();
        match payload.target {
            ChallengeSimulationTarget::SubstituteDefault => {
                let mut guard = lock_state(&self.shared_state);
                let previous_mode = guard.default_challenge_mode;
                guard.default_challenge_mode = params.mode;
                Ok(ChallengeSimulationConfigured {
                    previous_mode,
                    active_mode: params.mode,
                    target: payload.target,
                })
            }
            ChallengeSimulationTarget::Holding {
                object_role,
                target_root,
            } => {
                if !scope.admitted_object_roles().contains(&object_role) {
                    return Err(
                        SeedHostSubstituteControlError::ObjectRoleOutsideAuthorityScope {
                            object_role,
                        },
                    );
                }
                let scheme_id = target_root.scheme_id();
                if !scope.admitted_commitment_schemes().contains(&scheme_id) {
                    return Err(
                        SeedHostSubstituteControlError::CommitmentSchemeOutsideAuthorityScope {
                            scheme_id,
                        },
                    );
                }
                let mut guard = lock_state(&self.shared_state);
                let default_mode = guard.default_challenge_mode;
                let previous_mode = guard
                    .challenge_overrides
                    .insert((object_role, target_root), params.mode)
                    .unwrap_or(default_mode);
                Ok(ChallengeSimulationConfigured {
                    previous_mode,
                    active_mode: params.mode,
                    target: payload.target,
                })
            }
        }
    }
}
