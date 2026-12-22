//! Setup validation (`try_new`), control/clock/confirmation/refusal/budget/snapshot methods, [`SubmissionSubstituteSubjectFactory`], and [`ISubmissionPortContractDriver`] implementations for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};

use crate::declaration::{
    MAX_SPONSOR_UNITS, MIN_SPONSOR_UNITS, SubmissionFundingMode, SubmissionMemberDeclaration,
    SubmissionSettlementStatus, SubmissionSlotIdentifier,
};
use crate::error::{
    PreEffectRecoveryAction, PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SubmissionError, SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams, ValueRefusalRecoveryAction,
};

use super::interface::{
    AdvanceConfirmationTierParams, AdvanceConfirmationTierPayload, AdvanceConfirmationTierReturn,
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractConfirmationParams, AdvancePortContractConfirmationPayload,
    AdvanceSubmissionClockParams, AdvanceSubmissionClockPayload, AdvanceSubmissionClockReturn,
    ConfirmationTierAdvanced, ISubmissionPortContractDriver, ISubmissionPortContractSubjectFactory,
    InspectSubmissionSnapshotParams, InspectSubmissionSnapshotPayload, ObservedRefusalRecorded,
    PortContractClockFuture, PortContractConfirmationFuture,
    PrepareSubmissionContractSubjectParams, PrepareSubmissionContractSubjectPayload,
    PrepareSubmissionContractSubjectReturn, PreparedSubmissionPortContractSubject,
    RecordObservedRefusalParams, RecordObservedRefusalPayload, RecordObservedRefusalReturn,
    SetSponsorBudgetParams, SetSponsorBudgetPayload, SetSponsorBudgetReturn, SponsorBudgetUpdated,
    SubmissionClockAdvanced, SubmissionPortSubstitute, SubmissionPortSubstituteConstructorParams,
    SubmissionPortSubstituteSnapshot, SubmissionPortSubstituteTryNewReturn,
    SubmissionStateTransitioned, SubmissionSubstituteControlError, SubmissionSubstituteMemberError,
    SubmissionSubstituteSetupError, SubmissionSubstituteState, SubmissionSubstituteSubjectFactory,
    SubmissionSubstituteSubjectFactoryConstructorParams,
    SubmissionSubstituteSubjectFactoryTryNewReturn, TransitionSubmissionStateParams,
    TransitionSubmissionStatePayload,
};
use super::interface_substitute::{StoredSubmissionEntry, SubstituteState};

fn validate_setup_invariants(
    declaration: &SubmissionMemberDeclaration,
    initial_unix_millis: u64,
    initial_sponsor_budget_units: u64,
    units_per_sponsored_submission: u64,
) -> Result<NonZeroU64, SubmissionSubstituteSetupError> {
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(SubmissionSubstituteSetupError::ZeroInitialTimestamp);
    };
    match declaration.funding_mode() {
        SubmissionFundingMode::SelfFunded => {
            if initial_sponsor_budget_units != 0 {
                return Err(
                    SubmissionSubstituteSetupError::SelfFundedForbidsSponsorBudget {
                        actual_units: initial_sponsor_budget_units,
                    },
                );
            }
            if units_per_sponsored_submission != 0 {
                return Err(SubmissionSubstituteSetupError::SponsorCostOutOfBounds {
                    funding_mode: SubmissionFundingMode::SelfFunded,
                    actual_units: units_per_sponsored_submission,
                    min_units: 0,
                    max_units: 0,
                });
            }
        }
        SubmissionFundingMode::Sponsored => {
            if initial_sponsor_budget_units > MAX_SPONSOR_UNITS {
                return Err(
                    SubmissionSubstituteSetupError::SponsorBudgetExceedsMaximum {
                        actual_units: initial_sponsor_budget_units,
                        max_units: MAX_SPONSOR_UNITS,
                    },
                );
            }
            let max_cost = declaration.max_sponsor_units();
            if !(MIN_SPONSOR_UNITS..=max_cost).contains(&units_per_sponsored_submission) {
                return Err(SubmissionSubstituteSetupError::SponsorCostOutOfBounds {
                    funding_mode: SubmissionFundingMode::Sponsored,
                    actual_units: units_per_sponsored_submission,
                    min_units: MIN_SPONSOR_UNITS,
                    max_units: max_cost,
                });
            }
        }
    }
    Ok(nonzero_ts)
}

impl SubmissionPortSubstitute {
    /// Validates initial virtual-clock timestamp and funding-mode sponsorship invariants and constructs a stateful in-memory [`SubmissionPortSubstitute`] (`RO-01`, `RO-02`, `LC07`).
    pub fn try_new(
        params: SubmissionPortSubstituteConstructorParams,
    ) -> SubmissionPortSubstituteTryNewReturn {
        let current_unix_millis = validate_setup_invariants(
            &params.declaration,
            params.initial_unix_millis,
            params.initial_sponsor_budget_units,
            params.units_per_sponsored_submission,
        )?;
        Ok(Self {
            declaration: params.declaration,
            units_per_sponsored_submission: params.units_per_sponsored_submission,
            enforce_monotonic_nonce_floor: params.enforce_monotonic_nonce_floor,
            shared_state: Arc::new(Mutex::new(SubstituteState {
                submissions: BTreeMap::new(),
                consumed_nonces: BTreeMap::new(),
                highest_consumed_nonce: BTreeMap::new(),
                grantee_spent_units: BTreeMap::new(),
                active_state: params.initial_state,
                confirmation_mode: params.confirmation_mode,
                current_unix_millis,
                remaining_sponsor_budget_units: params.initial_sponsor_budget_units,
            })),
        })
    }

    /// Transitions the active outer-edge or healthy [`SubmissionSubstituteState`] atomically under the state mutex.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionSubmissionStateParams,
        _payload: TransitionSubmissionStatePayload,
    ) -> SubmissionStateTransitioned {
        let mut guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        SubmissionStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances the virtual clock atomically via `NonZeroU64::checked_add` without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceSubmissionClockParams,
        _payload: AdvanceSubmissionClockPayload,
    ) -> AdvanceSubmissionClockReturn {
        let mut guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous_unix_millis = guard.current_unix_millis;
        let Some(updated_unix_millis) = previous_unix_millis.checked_add(params.delta_millis)
        else {
            return Err(SubmissionSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: previous_unix_millis.get(),
                delta_millis: params.delta_millis,
            });
        };
        guard.current_unix_millis = updated_unix_millis;
        Ok(SubmissionClockAdvanced {
            previous_unix_millis: previous_unix_millis.get(),
            current_unix_millis: updated_unix_millis.get(),
        })
    }

    /// Advances confirmation for a known submission monotonically across declared [`protocol_products::deployment_identity::SettlementTierIdentifier`] tiers (`LC-13`).
    pub fn advance_confirmation_tier(
        &self,
        params: AdvanceConfirmationTierParams,
        payload: AdvanceConfirmationTierPayload,
    ) -> AdvanceConfirmationTierReturn {
        if !self
            .declaration
            .supported_confirmation_tiers()
            .contains(&params.target_tier)
        {
            return Err(
                SubmissionSubstituteControlError::ConfirmationTierNotSupported {
                    tier: params.target_tier,
                },
            );
        }
        let mut guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let confirmed_at_unix_millis = guard.current_unix_millis.get();
        let Some(entry) = guard.submissions.get_mut(&payload.deduplication_key) else {
            return Err(SubmissionSubstituteControlError::UnknownSubmissionKey);
        };
        let record = match entry {
            StoredSubmissionEntry::Positive(record) => record,
            StoredSubmissionEntry::ObservedRefusal(_) => {
                return Err(SubmissionSubstituteControlError::RecordAlreadyObservedRefusal);
            }
        };
        if let Some(current_tier) = record.observed_tier
            && current_tier > params.target_tier
        {
            return Err(
                SubmissionSubstituteControlError::ConfirmationTierRegression {
                    current_tier,
                    requested_tier: params.target_tier,
                },
            );
        }
        let previous_tier = record.observed_tier;
        record.observed_tier = Some(params.target_tier);
        record.settlement_tier = params.target_tier;
        record.settled_at_unix_millis = confirmed_at_unix_millis;
        if record.settlement_status == SubmissionSettlementStatus::BroadcastCommitted {
            record.settlement_status = SubmissionSettlementStatus::ConfirmedAtTier;
        }
        Ok(ConfirmationTierAdvanced {
            previous_tier,
            observed_tier: params.target_tier,
            confirmed_at_unix_millis,
        })
    }

    /// Records a data-only [`boundary_wrappers::idempotency_primitives::ObservedServiceSettlement`] refusal on an absent or pending-unconfirmed key (`XA-03`).
    pub fn record_observed_refusal(
        &self,
        params: RecordObservedRefusalParams,
        payload: RecordObservedRefusalPayload,
    ) -> RecordObservedRefusalReturn {
        let mut guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.submissions.get(&payload.deduplication_key) {
            match existing {
                StoredSubmissionEntry::ObservedRefusal(_) => {
                    return Err(SubmissionSubstituteControlError::RecordAlreadyObservedRefusal);
                }
                StoredSubmissionEntry::Positive(record) => {
                    if record.observed_tier.is_some() {
                        return Err(SubmissionSubstituteControlError::RecordAlreadyPositiveReceipt);
                    }
                    let observed_at = params.observation.observed_at_unix_millis();
                    if record.submitted_at_unix_millis > observed_at {
                        return Err(
                            SubmissionSubstituteControlError::ObservationPrecedesSubmission {
                                submitted_at_unix_millis: record.submitted_at_unix_millis,
                                observed_at_unix_millis: observed_at,
                            },
                        );
                    }
                }
            }
        }
        let fact_kind = params.observation.fact_kind();
        guard.submissions.insert(
            payload.deduplication_key.clone(),
            StoredSubmissionEntry::ObservedRefusal(Box::new(params.observation)),
        );
        Ok(ObservedRefusalRecorded {
            deduplication_key: payload.deduplication_key,
            fact_kind,
        })
    }

    /// Updates `remaining_sponsor_budget_units` while enforcing `SelfFunded` zero-budget and `Sponsored` `MAX_SPONSOR_UNITS` bounds (`RO-01`, `RO-02`, `LC07`).
    pub fn set_remaining_sponsor_budget(
        &self,
        params: SetSponsorBudgetParams,
        _payload: SetSponsorBudgetPayload,
    ) -> SetSponsorBudgetReturn {
        match self.declaration.funding_mode() {
            SubmissionFundingMode::SelfFunded => {
                if params.remaining_units != 0 {
                    return Err(
                        SubmissionSubstituteControlError::SelfFundedForbidsSponsorBudget {
                            actual_units: params.remaining_units,
                        },
                    );
                }
            }
            SubmissionFundingMode::Sponsored => {
                if params.remaining_units > MAX_SPONSOR_UNITS {
                    return Err(
                        SubmissionSubstituteControlError::SponsorBudgetExceedsMaximum {
                            actual_units: params.remaining_units,
                            max_units: MAX_SPONSOR_UNITS,
                        },
                    );
                }
            }
        }
        let mut guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous_units = guard.remaining_sponsor_budget_units;
        guard.remaining_sponsor_budget_units = params.remaining_units;
        Ok(SponsorBudgetUpdated {
            previous_units,
            remaining_units: params.remaining_units,
        })
    }

    /// Projects a secret-free diagnostic snapshot of substitute metadata and table counts.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        _params: InspectSubmissionSnapshotParams,
        _payload: InspectSubmissionSnapshotPayload,
    ) -> SubmissionPortSubstituteSnapshot {
        let guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut confirmed_submission_count = 0_usize;
        let mut pending_submission_count = 0_usize;
        let mut observed_refusal_count = 0_usize;
        for entry in guard.submissions.values() {
            match entry {
                StoredSubmissionEntry::Positive(record) => {
                    if record.observed_tier.is_some() {
                        confirmed_submission_count = confirmed_submission_count.saturating_add(1);
                    } else {
                        pending_submission_count = pending_submission_count.saturating_add(1);
                    }
                }
                StoredSubmissionEntry::ObservedRefusal(_) => {
                    observed_refusal_count = observed_refusal_count.saturating_add(1);
                }
            }
        }
        let mut consumed_nonce_count = 0_usize;
        for scope_nonces in guard.consumed_nonces.values() {
            consumed_nonce_count = consumed_nonce_count.saturating_add(scope_nonces.len());
        }
        SubmissionPortSubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state: guard.active_state,
            confirmation_mode: guard.confirmation_mode,
            current_unix_millis: guard.current_unix_millis.get(),
            remaining_sponsor_budget_units: guard.remaining_sponsor_budget_units,
            submission_count: guard.submissions.len(),
            confirmed_submission_count,
            pending_submission_count,
            observed_refusal_count,
            consumed_nonce_count,
        }
    }
}

impl ISubmissionPortContractDriver for SubmissionPortSubstitute {
    fn advance_confirmation<'a>(
        &'a self,
        params: AdvancePortContractConfirmationParams,
        payload: AdvancePortContractConfirmationPayload,
    ) -> PortContractConfirmationFuture<'a> {
        let outcome = self
            .advance_confirmation_tier(
                AdvanceConfirmationTierParams {
                    target_tier: params.target_tier,
                },
                AdvanceConfirmationTierPayload {
                    deduplication_key: payload.deduplication_key,
                },
            )
            .map(|advanced| advanced.observed_tier)
            .map_err(|_| {
                SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
                    identifier: self.declaration.identifier(),
                    member_source: Box::new(
                        SubmissionSubstituteMemberError::ConfirmationControlRejected {
                            target_tier: params.target_tier,
                        },
                    ),
                    outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: None,
                    },
                })
            });
        Box::pin(std::future::ready(outcome))
    }

    fn advance_subject_clock<'a>(
        &'a self,
        params: AdvancePortContractClockParams,
        _payload: AdvancePortContractClockPayload,
    ) -> PortContractClockFuture<'a> {
        let outcome = self
            .advance_virtual_clock(
                AdvanceSubmissionClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubmissionClockPayload,
            )
            .map(|advanced| advanced.current_unix_millis)
            .map_err(|err| {
                let (current_unix_millis, delta_millis) = match err {
                    SubmissionSubstituteControlError::VirtualClockOverflow {
                        current_unix_millis,
                        delta_millis,
                    } => (current_unix_millis, delta_millis),
                    SubmissionSubstituteControlError::UnknownSubmissionKey
                    | SubmissionSubstituteControlError::ConfirmationTierNotSupported { .. }
                    | SubmissionSubstituteControlError::ConfirmationTierRegression { .. }
                    | SubmissionSubstituteControlError::RecordAlreadyObservedRefusal
                    | SubmissionSubstituteControlError::RecordAlreadyPositiveReceipt
                    | SubmissionSubstituteControlError::ObservationPrecedesSubmission { .. }
                    | SubmissionSubstituteControlError::SelfFundedForbidsSponsorBudget { .. }
                    | SubmissionSubstituteControlError::SponsorBudgetExceedsMaximum { .. } => {
                        (0, params.delta_millis)
                    }
                };
                SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
                    identifier: self.declaration.identifier(),
                    member_source: Box::new(
                        SubmissionSubstituteMemberError::ClockArithmeticOverflow {
                            current_unix_millis,
                            delta_millis,
                        },
                    ),
                    outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                        recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                        unconsumed_signed_intent: None,
                    },
                })
            });
        Box::pin(std::future::ready(outcome))
    }
}

impl SubmissionSubstituteSubjectFactory {
    /// Validates default timestamp and funding-mode sponsorship invariants and constructs a reusable subject factory.
    pub fn try_new(
        params: SubmissionSubstituteSubjectFactoryConstructorParams,
    ) -> SubmissionSubstituteSubjectFactoryTryNewReturn {
        let default_initial_unix_millis = validate_setup_invariants(
            &params.declaration,
            params.default_initial_unix_millis,
            params.default_sponsor_budget_units,
            params.units_per_sponsored_submission,
        )?;
        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis,
            default_sponsor_budget_units: params.default_sponsor_budget_units,
            units_per_sponsored_submission: params.units_per_sponsored_submission,
            enforce_monotonic_nonce_floor: params.enforce_monotonic_nonce_floor,
        })
    }

    /// Borrows the validated [`SubmissionMemberDeclaration`] shared across spawned subjects.
    #[must_use]
    pub const fn declaration(&self) -> &SubmissionMemberDeclaration {
        &self.declaration
    }

    /// Returns the default starting virtual-clock Unix timestamp in milliseconds.
    #[must_use]
    pub const fn default_initial_unix_millis(&self) -> u64 {
        self.default_initial_unix_millis.get()
    }

    /// Returns the default initial sponsor pool budget units.
    #[must_use]
    pub const fn default_sponsor_budget_units(&self) -> u64 {
        self.default_sponsor_budget_units
    }

    /// Returns the per-submission sponsorship cost units.
    #[must_use]
    pub const fn units_per_sponsored_submission(&self) -> u64 {
        self.units_per_sponsored_submission
    }

    /// Returns whether spawned subjects enforce the monotonic nonce floor.
    #[must_use]
    pub const fn enforce_monotonic_nonce_floor(&self) -> bool {
        self.enforce_monotonic_nonce_floor
    }
}

impl ISubmissionPortContractSubjectFactory for SubmissionSubstituteSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareSubmissionContractSubjectParams,
        _payload: PrepareSubmissionContractSubjectPayload,
    ) -> PrepareSubmissionContractSubjectReturn {
        let budget = params
            .initial_sponsor_budget_units
            .unwrap_or(self.default_sponsor_budget_units);
        let substitute =
            SubmissionPortSubstitute::try_new(SubmissionPortSubstituteConstructorParams {
                declaration: self.declaration.clone(),
                initial_state: SubmissionSubstituteState::Healthy,
                confirmation_mode: params.confirmation_mode,
                initial_unix_millis: params.initial_unix_millis,
                initial_sponsor_budget_units: budget,
                units_per_sponsored_submission: self.units_per_sponsored_submission,
                enforce_monotonic_nonce_floor: self.enforce_monotonic_nonce_floor,
            })
            .map_err(|setup_err| {
                let slot = match setup_err {
                    SubmissionSubstituteSetupError::ZeroInitialTimestamp
                    | SubmissionSubstituteSetupError::UnknownIdentifierName { .. } => {
                        SubmissionSlotIdentifier::SignedIntent
                    }
                    SubmissionSubstituteSetupError::SelfFundedForbidsSponsorBudget { .. }
                    | SubmissionSubstituteSetupError::SponsorBudgetExceedsMaximum { .. }
                    | SubmissionSubstituteSetupError::SponsorCostOutOfBounds { .. } => {
                        SubmissionSlotIdentifier::SponsorshipEnvelope
                    }
                };
                SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
                    refusal: TypedSubmissionRefusal::PreEffect {
                        disposition: PreEffectSubmissionDisposition::ValueRefusal,
                        identifier: Some(self.declaration.identifier()),
                        detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal { slot },
                        unconsumed_signed_intent: None,
                    },
                })
            })?;
        let shared = Arc::new(substitute);
        let shared_for_port = Arc::clone(&shared);
        let port: crate::reconcile::SharedSubmissionPort = shared_for_port;
        let driver: super::interface::SharedSubmissionPortContractDriver = shared;
        Ok(PreparedSubmissionPortContractSubject {
            declaration: self.declaration.clone(),
            port,
            current_unix_millis: params.initial_unix_millis,
            driver,
        })
    }
}
