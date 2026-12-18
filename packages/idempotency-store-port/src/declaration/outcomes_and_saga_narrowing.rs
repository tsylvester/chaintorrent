//! Narrowed outcome/saga witnesses and infallible outcome-record and saga-progress constructor implementations for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};

use super::interface::{
    ClassifiedOutcomeRecord, FencedSagaEscalationParams, IdempotencyNamespace,
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InitialSagaRunProgressParams, MultiUseOutputCustodyMode,
    NamespacedSagaRunKey, NamespacedStageKey, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordConstructorParams,
    ObservedSettlementOutcomeRecordReturn, OutcomeOutputSlotDeclaration, ReclaimedSagaRunParams,
    SagaEscalationState, SagaOperatorAlertState, SagaRunLifecycleState, SagaRunProgressRecord,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, ValidSagaLifecycleAndEscalation,
};

impl MultiUseOutputCustodyMode {
    /// Complete ordered array of both closed [`MultiUseOutputCustodyMode`] variants.
    pub const ALL: [Self; 2] = [Self::PublicCanonical, Self::EncryptedAtRest];

    /// Projects the multi-use [`OutputSlotCustodyMode`] (`is_single_use() == false`).
    #[must_use]
    pub const fn to_custody_mode(self) -> OutputSlotCustodyMode {
        match self {
            Self::PublicCanonical => OutputSlotCustodyMode::PublicMultiUse,
            Self::EncryptedAtRest => OutputSlotCustodyMode::EncryptedMultiUse,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this multi-use custody mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicCanonical => "public_canonical",
            Self::EncryptedAtRest => "encrypted_at_rest",
        }
    }
}

impl ValidOutcomeOutputSlotKind {
    /// Projects the aligned [`OutputSlotCustodyMode`] for this output slot kind.
    #[must_use]
    pub const fn custody_mode(self) -> OutputSlotCustodyMode {
        match self {
            Self::MultiUse(mode) => mode.to_custody_mode(),
            Self::IssuanceSecret(_) => OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            Self::DeploymentAllocation(_) | Self::SignedIntent(_) | Self::ClaimVoucher(_) => {
                OutputSlotCustodyMode::PublicSingleUseClaimOnce
            }
        }
    }

    /// Projects the aligned `Option<SingleUseCustodySlotForm>` (`None` on `MultiUse`, `Some` on single-use).
    #[must_use]
    pub const fn single_use_custody_form(self) -> Option<SingleUseCustodySlotForm> {
        match self {
            Self::MultiUse(_) => None,
            Self::DeploymentAllocation(desc) => {
                Some(SingleUseCustodySlotForm::DeploymentAllocation(desc))
            }
            Self::IssuanceSecret(desc) => Some(SingleUseCustodySlotForm::IssuanceSecret(desc)),
            Self::SignedIntent(desc) => Some(SingleUseCustodySlotForm::SignedIntent(desc)),
            Self::ClaimVoucher(desc) => Some(SingleUseCustodySlotForm::ClaimVoucher(desc)),
        }
    }
}

impl OutcomeOutputSlotDeclaration {
    /// Constructs [`OutcomeOutputSlotDeclaration`] infallibly from [`ValidOutcomeOutputSlotParams`].
    #[must_use]
    pub const fn from_valid_slot(params: ValidOutcomeOutputSlotParams) -> Self {
        Self {
            slot_index: params.slot_index,
            custody_mode: params.slot_kind.custody_mode(),
            single_use_custody_form: params.slot_kind.single_use_custody_form(),
        }
    }
}

impl IdempotencyOutcomeRecordForm {
    /// Constructs an `ObservedSettlement` [`IdempotencyOutcomeRecordForm`] without runtime checks.
    #[must_use]
    pub const fn from_observed_settlement_form(
        params: ObservedSettlementOutcomeFormParams,
    ) -> Self {
        Self {
            minimum_record_version: params.minimum_record_version,
            arm_form: IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: params.allowed_fact_kind,
            },
        }
    }

    /// Constructs a `1`-slot `OutputProducts` [`IdempotencyOutcomeRecordForm`] without runtime checks.
    #[must_use]
    pub fn from_single_output_slot(params: SingleOutputOutcomeFormParams) -> Self {
        Self {
            minimum_record_version: params.minimum_record_version,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![params.output_slot],
            },
        }
    }
}

impl IdempotencyOutcomeRecord {
    /// Projects this outcome record's narrowed [`NamespacedStageKey`].
    #[must_use]
    pub fn namespaced_stage_key(&self) -> NamespacedStageKey {
        NamespacedStageKey {
            namespace: self.namespace.clone(),
            stage_key: self.stage_key,
        }
    }
}

impl ObservedSettlementOutcomeRecord {
    /// Validates an observed-settlement outcome candidate through [`SettlementOutcomeEnvelope::try_new`] and [`IdempotencyOutcomeRecord::try_new`].
    pub fn try_new(
        params: ObservedSettlementOutcomeRecordConstructorParams,
    ) -> ObservedSettlementOutcomeRecordReturn {
        let envelope =
            SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version: params.record_version,
                fencing_token: params.fencing_token,
                settled_at_unix_millis: params.settled_at_unix_millis,
                payload: SettlementOutcomePayload::ObservedSettlement(
                    params.observed_settlement.clone(),
                ),
            })?;
        let record =
            IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                namespace: params.namespace,
                stage_key: params.stage_key,
                input_fingerprint: params.input_fingerprint,
                deduplication_identity: params.deduplication_identity,
                envelope,
                output_slot_declarations: Vec::new(),
            })?;
        Ok(Self {
            record,
            observed_settlement: params.observed_settlement,
        })
    }

    /// Partitions a validated [`IdempotencyOutcomeRecord`] into `OutputProducts` vs `ObservedSettlement` without re-validation.
    #[must_use]
    pub fn classify(outcome: IdempotencyOutcomeRecord) -> ClassifiedOutcomeRecord {
        match outcome.envelope().payload() {
            SettlementOutcomePayload::OutputProducts { .. } => {
                ClassifiedOutcomeRecord::OutputProducts(Box::new(outcome))
            }
            SettlementOutcomePayload::ObservedSettlement(observed) => {
                let observed_settlement = observed.clone();
                ClassifiedOutcomeRecord::ObservedSettlement(Box::new(Self {
                    record: outcome,
                    observed_settlement,
                }))
            }
        }
    }

    /// Borrows the underlying [`IdempotencyOutcomeRecord`].
    #[must_use]
    pub const fn record(&self) -> &IdempotencyOutcomeRecord {
        &self.record
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        self.record.namespace()
    }

    /// Returns the stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.record.stage_key()
    }

    /// Projects the narrowed [`NamespacedStageKey`].
    #[must_use]
    pub fn namespaced_stage_key(&self) -> NamespacedStageKey {
        self.record.namespaced_stage_key()
    }

    /// Returns the recorded [`InputFingerprint`].
    #[must_use]
    pub const fn input_fingerprint(&self) -> InputFingerprint {
        self.record.input_fingerprint()
    }

    /// Borrows the optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn deduplication_identity(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.record.deduplication_identity()
    }

    /// Returns the additive [`SettlementOutcomeRecordVersion`].
    #[must_use]
    pub const fn record_version(&self) -> SettlementOutcomeRecordVersion {
        self.record.record_version()
    }

    /// Returns the authoritative [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.record.fencing_token()
    }

    /// Returns the settlement Unix timestamp in milliseconds.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        self.record.settled_at_unix_millis()
    }

    /// Borrows the data-only [`ObservedServiceSettlement`].
    #[must_use]
    pub const fn observed_settlement(&self) -> &ObservedServiceSettlement {
        &self.observed_settlement
    }

    /// Projects the [`ObservedSettlementFactKind`].
    #[must_use]
    pub const fn fact_kind(&self) -> ObservedSettlementFactKind {
        self.observed_settlement.fact_kind()
    }

    /// Consumes this narrowed record back into [`IdempotencyOutcomeRecord`].
    #[must_use]
    pub fn into_record(self) -> IdempotencyOutcomeRecord {
        self.record
    }
}

impl SagaOperatorAlertState {
    /// Complete ordered array of both closed [`SagaOperatorAlertState`] variants.
    pub const ALL: [Self; 2] = [Self::PendingOperatorAlert, Self::AlertDispatched];

    /// Projects the non-`Clear` [`SagaEscalationState`].
    #[must_use]
    pub const fn to_escalation_state(self) -> SagaEscalationState {
        match self {
            Self::PendingOperatorAlert => SagaEscalationState::PendingOperatorAlert,
            Self::AlertDispatched => SagaEscalationState::AlertDispatched,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this alert state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PendingOperatorAlert => "pending_operator_alert",
            Self::AlertDispatched => "alert_dispatched",
        }
    }
}

impl ValidSagaLifecycleAndEscalation {
    /// Projects the [`SagaRunLifecycleState`].
    #[must_use]
    pub const fn lifecycle_state(self) -> SagaRunLifecycleState {
        match self {
            Self::ExecutingForward { .. } => SagaRunLifecycleState::ExecutingForward,
            Self::CompensatingReverse { .. } => SagaRunLifecycleState::CompensatingReverse,
            Self::Finalizing { .. } => SagaRunLifecycleState::Finalizing,
            Self::Completed { .. } => SagaRunLifecycleState::Completed,
            Self::CompensatedAborted { .. } => SagaRunLifecycleState::CompensatedAborted,
            Self::EscalatedUnresolvable { .. } => SagaRunLifecycleState::EscalatedUnresolvable,
        }
    }

    /// Projects the consistent [`SagaEscalationState`].
    #[must_use]
    pub const fn escalation_state(self) -> SagaEscalationState {
        match self {
            Self::ExecutingForward { escalation_state }
            | Self::CompensatingReverse { escalation_state }
            | Self::Finalizing { escalation_state }
            | Self::Completed { escalation_state }
            | Self::CompensatedAborted { escalation_state } => escalation_state,
            Self::EscalatedUnresolvable { alert_state } => alert_state.to_escalation_state(),
        }
    }
}

impl SagaRunProgressRecord {
    /// Projects this saga checkpoint's narrowed [`NamespacedSagaRunKey`].
    #[must_use]
    pub fn namespaced_run_key(&self) -> NamespacedSagaRunKey {
        NamespacedSagaRunKey {
            namespace: self.namespace.clone(),
            run_key: self.run_key,
        }
    }

    /// Constructs an initial empty-stages [`SagaRunProgressRecord`] at `run_key.issued_at_unix_millis()` without runtime checks.
    #[must_use]
    pub fn from_initial_run(params: InitialSagaRunProgressParams) -> Self {
        let updated_at_unix_millis = params.run_key.run_key().issued_at_unix_millis();
        Self {
            record_version: params.record_version,
            namespace: params.run_key.namespace,
            run_key: params.run_key.run_key,
            fencing_token: params.fencing_token,
            updated_at_unix_millis,
            lifecycle_state: params.lifecycle_and_escalation.lifecycle_state(),
            escalation_state: params.lifecycle_and_escalation.escalation_state(),
            compensable_stages: Vec::new(),
        }
    }

    /// Reclaims a [`super::interface::LapsedSagaLease`] at `reclaimed_fencing_token` and `observed_at_unix_millis` without runtime checks.
    #[must_use]
    pub fn from_lapsed_reclamation(params: ReclaimedSagaRunParams) -> Self {
        let observed_at_unix_millis = params.lapsed_lease.observed_at_unix_millis();
        let mut record = params.lapsed_lease.into_progress_record();
        record.fencing_token = params.reclaimed_fencing_token;
        record.updated_at_unix_millis = observed_at_unix_millis;
        record
    }

    /// Transitions an existing [`SagaRunProgressRecord`] to `EscalatedUnresolvable` and `alert_state` at `fencing_token` without runtime checks.
    #[must_use]
    pub fn from_fenced_escalation(params: FencedSagaEscalationParams) -> Self {
        let mut record = params.previous_record;
        record.fencing_token = params.fencing_token;
        record.lifecycle_state = SagaRunLifecycleState::EscalatedUnresolvable;
        record.escalation_state = params.alert_state.to_escalation_state();
        record
    }
}
