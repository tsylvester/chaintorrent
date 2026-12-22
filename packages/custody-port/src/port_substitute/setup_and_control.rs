//! Setup validation, infallible factory construction, state-transition/snapshot controls, and subject-factory/fault-controller trait implementations for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};

use boundary_wrappers::idempotency_primitives::{FencingToken, MIN_ISSUED_AT_UNIX_MILLIS};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};

use crate::call::CustodyCallMember;
use crate::declaration::{CustodyMemberDeclaration, MIN_CUSTODY_KEY_GENERATION};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams,
    CustodyUnconsumedSlotSet, PreCustodyDisposition,
};

use super::interface::{
    CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES, CustodyPortSubstitute,
    CustodyPortSubstituteConstructorParams, CustodyPortSubstituteTryNewReturn,
    CustodySubstituteFromFactoryParams, CustodySubstituteSetupError, CustodySubstituteSnapshot,
    CustodySubstituteState, CustodySubstituteStateTransitioned, CustodySubstituteSubjectFactory,
    CustodySubstituteSubjectFactoryConstructorParams, CustodySubstituteSubjectFactoryTryNewReturn,
    ICustodyPortContractFaultController, ICustodyPortContractSubjectFactory,
    InspectCustodySubstituteSnapshotParams, InspectCustodySubstituteSnapshotPayload,
    PrepareCustodyPortContractSubjectParams, PrepareCustodyPortContractSubjectPayload,
    PrepareCustodyPortContractSubjectReturn, PreparedCustodyPortContractSubject,
    SetCustodyContractFaultStateParams, SetCustodyContractFaultStatePayload,
    SetCustodyContractFaultStateReturn, TransitionCustodySubstituteStateParams,
    TransitionCustodySubstituteStatePayload,
};
use super::interface_substitute::SubstituteStateInner;

fn validate_setup_inputs(
    initial_unix_millis: u64,
    wrapping_key: &SecretWrapper,
) -> Result<NonZeroU64, CustodySubstituteSetupError> {
    if initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(CustodySubstituteSetupError::ZeroInitialTimestamp);
    }
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(CustodySubstituteSetupError::ZeroInitialTimestamp);
    };
    let expected_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES,
    };
    let actual_form = wrapping_key.form_descriptor();
    if actual_form != expected_form {
        return Err(CustodySubstituteSetupError::InvalidWrappingKeyForm { actual_form });
    }
    if wrapping_key
        .expose_secret_bytes()
        .iter()
        .all(|&b| b == 0_u8)
    {
        return Err(CustodySubstituteSetupError::AllZeroWrappingKeyMaterial);
    }
    Ok(nonzero_ts)
}

fn new_substitute_inner(
    initial_state: CustodySubstituteState,
    initial_unix_millis: u64,
) -> SubstituteStateInner {
    SubstituteStateInner {
        active_state: initial_state,
        initial_unix_millis,
        active_wrapping_key_generation: MIN_CUSTODY_KEY_GENERATION,
        retired_wrapping_key_count: 0_u32,
        erased_secret_buffer_count: 0_u32,
        next_cipher_nonce: 1_u64,
        last_fencing_token: FencingToken::initial(),
        roles: BTreeMap::new(),
        in_flight_keys: BTreeMap::new(),
        settled_keys: BTreeMap::new(),
    }
}

impl CustodyPortSubstitute {
    /// Validates `params` and initializes a stateful in-memory [`CustodyPortSubstitute`] at `MIN_CUSTODY_KEY_GENERATION`.
    pub fn try_new(
        params: CustodyPortSubstituteConstructorParams,
    ) -> CustodyPortSubstituteTryNewReturn {
        let nonzero_ts = validate_setup_inputs(params.initial_unix_millis, &params.wrapping_key)?;
        Ok(Self {
            declaration: params.declaration,
            wrapping_key: params.wrapping_key,
            shared_state: Arc::new(Mutex::new(new_substitute_inner(
                params.initial_state,
                nonzero_ts.get(),
            ))),
        })
    }

    /// Infallibly constructs a fresh isolated [`CustodyPortSubstitute`] from an already-validated [`CustodySubstituteSubjectFactory`].
    #[must_use]
    pub fn from_subject_factory(params: CustodySubstituteFromFactoryParams) -> Self {
        Self {
            declaration: params.factory.declaration,
            wrapping_key: params.factory.wrapping_key,
            shared_state: Arc::new(Mutex::new(new_substitute_inner(
                params.initial_state,
                params.initial_unix_millis.get(),
            ))),
        }
    }

    /// Synchronously transitions the substitute's explicit outer-edge [`CustodySubstituteState`] and returns prior and new states.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionCustodySubstituteStateParams,
        _payload: TransitionCustodySubstituteStatePayload,
    ) -> CustodySubstituteStateTransitioned {
        let mut guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        CustodySubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Synchronously aggregates secret-free counts, active state, and wrapping-key generation into [`CustodySubstituteSnapshot`].
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        _params: InspectCustodySubstituteSnapshotParams,
        _payload: InspectCustodySubstituteSnapshotPayload,
    ) -> CustodySubstituteSnapshot {
        let guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut active_blob_count = 0_usize;
        let mut staged_upgrade_blob_count = 0_usize;
        let mut entitlement_envelope_count = 0_usize;
        let mut encrypted_issuance_secret_count = 0_u32;

        for bucket in guard.roles.values() {
            active_blob_count = active_blob_count.saturating_add(bucket.active_headers.len());
            if let Some(staged) = &bucket.staged_upgrade {
                staged_upgrade_blob_count =
                    staged_upgrade_blob_count.saturating_add(staged.staged_headers.len());
            }
            entitlement_envelope_count =
                entitlement_envelope_count.saturating_add(bucket.entitlement_envelopes.len());
            let iss_u32 = u32::try_from(bucket.issuance_secrets.len()).unwrap_or(u32::MAX);
            encrypted_issuance_secret_count =
                encrypted_issuance_secret_count.saturating_add(iss_u32);
        }

        CustodySubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state: guard.active_state,
            active_wrapping_key_generation: guard.active_wrapping_key_generation,
            retired_wrapping_key_count: guard.retired_wrapping_key_count,
            active_blob_count,
            staged_upgrade_blob_count,
            entitlement_envelope_count,
            encrypted_issuance_secret_count,
            erased_secret_buffer_count: guard.erased_secret_buffer_count,
            in_flight_key_count: guard.in_flight_keys.len(),
            settled_key_count: guard.settled_keys.len(),
        }
    }
}

struct SubstituteFaultController {
    substitute: CustodyPortSubstitute,
}

impl ICustodyPortContractFaultController for SubstituteFaultController {
    fn set_fault_state(
        &self,
        params: SetCustodyContractFaultStateParams,
        _payload: SetCustodyContractFaultStatePayload,
    ) -> SetCustodyContractFaultStateReturn {
        let transitioned = self.substitute.transition_service_state(
            TransitionCustodySubstituteStateParams {
                target_state: params.target_state,
            },
            TransitionCustodySubstituteStatePayload,
        );
        Ok(transitioned.previous_state)
    }
}

impl CustodySubstituteSubjectFactory {
    /// Validates `params` and constructs a reusable [`CustodySubstituteSubjectFactory`].
    pub fn try_new(
        params: CustodySubstituteSubjectFactoryConstructorParams,
    ) -> CustodySubstituteSubjectFactoryTryNewReturn {
        let nonzero_ts =
            validate_setup_inputs(params.default_initial_unix_millis, &params.wrapping_key)?;
        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis: nonzero_ts,
            wrapping_key: params.wrapping_key,
        })
    }

    /// Borrows the validated [`CustodyMemberDeclaration`] bound to prepared substitute subjects.
    #[must_use]
    pub const fn declaration(&self) -> &CustodyMemberDeclaration {
        &self.declaration
    }

    /// Returns the validated default initial Unix timestamp in milliseconds.
    #[must_use]
    pub const fn default_initial_unix_millis(&self) -> u64 {
        self.default_initial_unix_millis.get()
    }

    /// Returns the validated default initial Unix timestamp as [`NonZeroU64`].
    #[must_use]
    pub const fn default_initial_nonzero_unix_millis(&self) -> NonZeroU64 {
        self.default_initial_unix_millis
    }
}

impl ICustodyPortContractSubjectFactory for CustodySubstituteSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCustodyPortContractSubjectParams,
        _payload: PrepareCustodyPortContractSubjectPayload,
    ) -> PrepareCustodyPortContractSubjectReturn {
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(CustodyError::new(CustodyErrorInfallibleParams {
                member_identifier: Some(self.declaration.identifier()),
                operation_kind: None,
                spec: CustodyErrorSpec::PreCustodyMemberSource {
                    disposition: PreCustodyDisposition::ValueRefusal,
                    failed_capability: CustodyFailedCapability::IdempotencyLeaseAndOutcome,
                    recovery_action: CustodyRecoveryAction::CorrectInputFormOrSelection,
                    source: Box::new(CustodySubstituteSetupError::ZeroInitialTimestamp),
                    unconsumed_inputs: CustodyUnconsumedInputs::new(
                        CustodyUnconsumedInputsInfallibleParams {
                            slots: CustodyUnconsumedSlotSet::Empty,
                        },
                    ),
                },
            }));
        }
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(CustodyError::new(CustodyErrorInfallibleParams {
                member_identifier: Some(self.declaration.identifier()),
                operation_kind: None,
                spec: CustodyErrorSpec::PreCustodyMemberSource {
                    disposition: PreCustodyDisposition::ValueRefusal,
                    failed_capability: CustodyFailedCapability::IdempotencyLeaseAndOutcome,
                    recovery_action: CustodyRecoveryAction::CorrectInputFormOrSelection,
                    source: Box::new(CustodySubstituteSetupError::ZeroInitialTimestamp),
                    unconsumed_inputs: CustodyUnconsumedInputs::new(
                        CustodyUnconsumedInputsInfallibleParams {
                            slots: CustodyUnconsumedSlotSet::Empty,
                        },
                    ),
                },
            }));
        };
        let substitute =
            CustodyPortSubstitute::from_subject_factory(CustodySubstituteFromFactoryParams {
                factory: self.clone(),
                initial_state: params.initial_state,
                initial_unix_millis: nonzero_ts,
            });
        let controller = Arc::new(SubstituteFaultController {
            substitute: substitute.clone(),
        });
        Ok(PreparedCustodyPortContractSubject {
            member: CustodyCallMember {
                declaration: self.declaration.clone(),
                port: Arc::new(substitute),
            },
            fault_controller: Some(controller),
        })
    }
}
