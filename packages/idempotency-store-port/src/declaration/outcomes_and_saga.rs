//! Additive-versioned data-only settlement outcome-record and run-level saga progress checkpoint implementations for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, MAX_SETTLED_OUTPUT_SLOTS,
    OutputSlotCustodyMode, SettlementOutcomeEnvelope, SettlementOutcomeKind,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};

use super::interface::{
    IdempotencyNamespace, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyOutcomeRecordFormReturn,
    IdempotencyOutcomeRecordReturn, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, OutcomeOutputSlotDeclarationReturn,
    SagaEscalationState, SagaRunLifecycleState, SagaRunProgressRecord,
    SagaRunProgressRecordConstructorParams, SagaRunProgressRecordReturn, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressEntryReturn, SagaStageProgressState,
    ServiceDeduplicationIdentity, SingleUseCustodySlotForm,
};

impl OutcomeOutputSlotDeclaration {
    /// Validates single-use custody form presence, eligibility, and at-rest encryption mode agreement.
    pub fn try_new(
        params: OutcomeOutputSlotDeclarationConstructorParams,
    ) -> OutcomeOutputSlotDeclarationReturn {
        if params.custody_mode.is_single_use() {
            let Some(form) = params.single_use_custody_form else {
                return Err(IdempotencyStoreDeclarationError::SingleUseOutputRequiresCustodyForm);
            };
            let validated_form = form.validate_custody_eligibility()?;
            if params.custody_mode.is_encrypted_at_rest()
                != validated_form.requires_at_rest_encryption()
            {
                return Err(IdempotencyStoreDeclarationError::OutputEncryptionModeMismatch);
            }
            Ok(Self {
                slot_index: params.slot_index,
                custody_mode: params.custody_mode,
                single_use_custody_form: Some(validated_form),
            })
        } else {
            if params.single_use_custody_form.is_some() {
                return Err(
                    IdempotencyStoreDeclarationError::MultiUseOutputRejectsSingleUseCustodyForm,
                );
            }
            Ok(Self {
                slot_index: params.slot_index,
                custody_mode: params.custody_mode,
                single_use_custody_form: None,
            })
        }
    }

    /// Returns the zero-based canonical output slot index.
    #[must_use]
    pub const fn slot_index(&self) -> u16 {
        self.slot_index
    }

    /// Returns the [`OutputSlotCustodyMode`] governing persistence and single-use claim-once delivery.
    #[must_use]
    pub const fn custody_mode(&self) -> OutputSlotCustodyMode {
        self.custody_mode
    }

    /// Returns the single-use custody slot form when `custody_mode.is_single_use()` holds, or `None` for multi-use outputs.
    #[must_use]
    pub const fn single_use_custody_form(&self) -> Option<SingleUseCustodySlotForm> {
        self.single_use_custody_form
    }
}

impl IdempotencyOutcomeRecordForm {
    /// Validates `1..=MAX_SETTLED_OUTPUT_SLOTS` in strictly ascending `slot_index` order on `OutputProducts`.
    pub fn try_new(
        params: IdempotencyOutcomeRecordFormConstructorParams,
    ) -> IdempotencyOutcomeRecordFormReturn {
        match &params.arm_form {
            IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
                if output_slots.is_empty() {
                    return Err(IdempotencyStoreDeclarationError::EmptyOutcomeOutputSlots);
                }
                if output_slots.len() > MAX_SETTLED_OUTPUT_SLOTS {
                    return Err(
                        IdempotencyStoreDeclarationError::OutcomeOutputSlotCountExceedsMaximum {
                            actual_count: output_slots.len(),
                            max_count: MAX_SETTLED_OUTPUT_SLOTS,
                        },
                    );
                }
                for pair in output_slots.windows(2) {
                    if let [previous, current] = pair {
                        let previous_slot_index = previous.slot_index();
                        let offending_slot_index = current.slot_index();
                        if offending_slot_index <= previous_slot_index {
                            return Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex {
                                previous_slot_index,
                                offending_slot_index,
                            });
                        }
                    }
                }
            }
            IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {}
        }
        Ok(Self {
            minimum_record_version: params.minimum_record_version,
            arm_form: params.arm_form,
        })
    }

    /// Returns the minimum retained [`SettlementOutcomeRecordVersion`] accepted on replay.
    #[must_use]
    pub const fn minimum_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.minimum_record_version
    }

    /// Borrows the closed [`IdempotencyOutcomeArmForm`] schema.
    #[must_use]
    pub const fn arm_form(&self) -> &IdempotencyOutcomeArmForm {
        &self.arm_form
    }
}

impl IdempotencyOutcomeRecord {
    /// Validates stage scope, causal settlement timestamp, slot-declaration alignment, and encrypted payload floors.
    pub fn try_new(
        params: IdempotencyOutcomeRecordConstructorParams,
    ) -> IdempotencyOutcomeRecordReturn {
        if !IdempotencyRecordTableKind::StageLeasesAndOutcomes
            .admits_scope_kind(params.stage_key.scope_kind())
        {
            return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: params.stage_key.scope_kind(),
            });
        }
        let issued_at_unix_millis = params.stage_key.issued_at_unix_millis();
        let settled_at_unix_millis = params.envelope.settled_at_unix_millis();
        if settled_at_unix_millis < issued_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue {
                    issued_at_unix_millis,
                    settled_at_unix_millis,
                },
            );
        }
        match params.envelope.payload() {
            SettlementOutcomePayload::ObservedSettlement(_) => {
                if !params.output_slot_declarations.is_empty() {
                    return Err(IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch);
                }
            }
            SettlementOutcomePayload::OutputProducts { slots } => {
                if slots.len() != params.output_slot_declarations.len() {
                    return Err(IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch);
                }
                for (slot, decl) in slots.iter().zip(params.output_slot_declarations.iter()) {
                    if slot.slot_index() != decl.slot_index()
                        || slot.custody_mode() != decl.custody_mode()
                    {
                        return Err(
                            IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch,
                        );
                    }
                }
                for slot in slots {
                    if slot.custody_mode().is_encrypted_at_rest() {
                        let actual_bytes = slot.encoded_bytes().len();
                        if !(MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES
                            ..=MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES)
                            .contains(&actual_bytes)
                        {
                            return Err(
                                IdempotencyStoreDeclarationError::EncryptedCiphertextLengthOutOfBounds {
                                    min_bytes: MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                                    max_bytes: MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                                    actual_bytes,
                                },
                            );
                        }
                    }
                }
            }
        }
        Ok(Self {
            namespace: params.namespace,
            stage_key: params.stage_key,
            input_fingerprint: params.input_fingerprint,
            deduplication_identity: params.deduplication_identity,
            envelope: params.envelope,
            output_slot_declarations: params.output_slot_declarations,
        })
    }

    /// Borrows the holder-scoped [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the recorded stage [`InputFingerprint`].
    #[must_use]
    pub const fn input_fingerprint(&self) -> InputFingerprint {
        self.input_fingerprint
    }

    /// Borrows the optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn deduplication_identity(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.deduplication_identity.as_ref()
    }

    /// Borrows the data-only [`SettlementOutcomeEnvelope`].
    #[must_use]
    pub const fn envelope(&self) -> &SettlementOutcomeEnvelope {
        &self.envelope
    }

    /// Borrows the aligned [`OutcomeOutputSlotDeclaration`] slice.
    #[must_use]
    pub fn output_slot_declarations(&self) -> &[OutcomeOutputSlotDeclaration] {
        &self.output_slot_declarations
    }

    /// Returns the envelope's additive [`SettlementOutcomeRecordVersion`].
    #[must_use]
    pub const fn record_version(&self) -> SettlementOutcomeRecordVersion {
        self.envelope.record_version()
    }

    /// Classifies which data-only arm this outcome record carries.
    #[must_use]
    pub const fn outcome_kind(&self) -> SettlementOutcomeKind {
        self.envelope.outcome_kind()
    }

    /// Returns the authoritative [`FencingToken`] under which this outcome settled.
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.envelope.fencing_token()
    }

    /// Returns the settlement Unix timestamp in milliseconds.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        self.envelope.settled_at_unix_millis()
    }

    /// Evaluates whether this outcome record satisfies `expected_form` on record version and arm schema.
    #[must_use]
    pub fn matches_form(&self, expected_form: &IdempotencyOutcomeRecordForm) -> bool {
        if self.record_version() < expected_form.minimum_record_version() {
            return false;
        }
        match (self.envelope.payload(), expected_form.arm_form()) {
            (
                SettlementOutcomePayload::OutputProducts { .. },
                IdempotencyOutcomeArmForm::OutputProducts { output_slots },
            ) => self.output_slot_declarations == *output_slots,
            (
                SettlementOutcomePayload::ObservedSettlement(observed),
                IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind },
            ) => match allowed_fact_kind {
                None => true,
                Some(allowed) => observed.fact_kind() == *allowed,
            },
            (
                SettlementOutcomePayload::OutputProducts { .. },
                IdempotencyOutcomeArmForm::ObservedSettlement { .. },
            )
            | (
                SettlementOutcomePayload::ObservedSettlement(_),
                IdempotencyOutcomeArmForm::OutputProducts { .. },
            ) => false,
        }
    }
}

impl SagaStageProgressEntry {
    /// Validates `StageExecution` stage scope, derived child key scopes, run correlation, and required transition keys.
    pub fn try_new(
        params: SagaStageProgressEntryConstructorParams,
    ) -> SagaStageProgressEntryReturn {
        if params.stage_key.scope_kind() != IdempotencyScopeKind::StageExecution {
            return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: params.stage_key.scope_kind(),
            });
        }
        if let Some(comp_key) = params.compensation_key {
            if comp_key.scope_kind() != IdempotencyScopeKind::SagaCompensation {
                return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    scope_kind: comp_key.scope_kind(),
                });
            }
            if comp_key.correlation_id() != params.stage_key.correlation_id() {
                return Err(IdempotencyStoreDeclarationError::SagaCorrelationMismatch);
            }
        }
        if let Some(fin_key) = params.finalizer_key {
            if fin_key.scope_kind() != IdempotencyScopeKind::SagaFinalizer {
                return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    scope_kind: fin_key.scope_kind(),
                });
            }
            if fin_key.correlation_id() != params.stage_key.correlation_id() {
                return Err(IdempotencyStoreDeclarationError::SagaCorrelationMismatch);
            }
        }
        match params.progress_state {
            SagaStageProgressState::ProvisionallyCommitted => {}
            SagaStageProgressState::CompensationInFlight
            | SagaStageProgressState::Compensated
            | SagaStageProgressState::CompensationUnresolvable => {
                if params.compensation_key.is_none() {
                    return Err(IdempotencyStoreDeclarationError::MissingSagaTransitionChildKey);
                }
            }
            SagaStageProgressState::FinalizerInFlight | SagaStageProgressState::Finalized => {
                if params.finalizer_key.is_none() {
                    return Err(IdempotencyStoreDeclarationError::MissingSagaTransitionChildKey);
                }
            }
        }
        Ok(Self {
            topological_index: params.topological_index,
            stage_key: params.stage_key,
            compensation_key: params.compensation_key,
            finalizer_key: params.finalizer_key,
            progress_state: params.progress_state,
        })
    }

    /// Returns the topological DAG stage index.
    #[must_use]
    pub const fn topological_index(&self) -> u16 {
        self.topological_index
    }

    /// Returns the forward `StageExecution` [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the optional `SagaCompensation` child [`StageIdempotencyKey`].
    #[must_use]
    pub const fn compensation_key(&self) -> Option<StageIdempotencyKey> {
        self.compensation_key
    }

    /// Returns the optional `SagaFinalizer` child [`StageIdempotencyKey`].
    #[must_use]
    pub const fn finalizer_key(&self) -> Option<StageIdempotencyKey> {
        self.finalizer_key
    }

    /// Returns the current [`SagaStageProgressState`].
    #[must_use]
    pub const fn progress_state(&self) -> SagaStageProgressState {
        self.progress_state
    }
}

impl SagaRunProgressRecord {
    /// Validates `SagaRun` scope, causal timestamp, `0..=64` strictly ascending stage entries, correlation, and escalation consistency.
    pub fn try_new(params: SagaRunProgressRecordConstructorParams) -> SagaRunProgressRecordReturn {
        if !IdempotencyRecordTableKind::SagaRuns.admits_scope_kind(params.run_key.scope_kind()) {
            return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                scope_kind: params.run_key.scope_kind(),
            });
        }
        let issued_at_unix_millis = params.run_key.issued_at_unix_millis();
        if params.updated_at_unix_millis < issued_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue {
                    issued_at_unix_millis,
                    settled_at_unix_millis: params.updated_at_unix_millis,
                },
            );
        }
        if params.compensable_stages.len() > MAX_SAGA_STAGE_PROGRESS_ENTRIES {
            return Err(
                IdempotencyStoreDeclarationError::SagaStageCountExceedsMaximum {
                    actual_count: params.compensable_stages.len(),
                    max_count: MAX_SAGA_STAGE_PROGRESS_ENTRIES,
                },
            );
        }
        for pair in params.compensable_stages.windows(2) {
            if let [previous, current] = pair {
                let previous_slot_index = previous.topological_index();
                let offending_slot_index = current.topological_index();
                if offending_slot_index <= previous_slot_index {
                    return Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex {
                        previous_slot_index,
                        offending_slot_index,
                    });
                }
            }
        }
        let mut has_unresolvable_stage = false;
        for entry in &params.compensable_stages {
            if entry.stage_key().correlation_id() != params.run_key.correlation_id() {
                return Err(IdempotencyStoreDeclarationError::SagaCorrelationMismatch);
            }
            if entry.progress_state() == SagaStageProgressState::CompensationUnresolvable {
                has_unresolvable_stage = true;
            }
        }
        if (params.lifecycle_state == SagaRunLifecycleState::EscalatedUnresolvable
            || has_unresolvable_stage)
            && params.escalation_state == SagaEscalationState::Clear
        {
            return Err(IdempotencyStoreDeclarationError::UnresolvableSagaRequiresEscalation);
        }
        Ok(Self {
            record_version: params.record_version,
            namespace: params.namespace,
            run_key: params.run_key,
            fencing_token: params.fencing_token,
            updated_at_unix_millis: params.updated_at_unix_millis,
            lifecycle_state: params.lifecycle_state,
            escalation_state: params.escalation_state,
            compensable_stages: params.compensable_stages,
        })
    }

    /// Returns the additive schema version governing this `saga_runs` checkpoint.
    #[must_use]
    pub const fn record_version(&self) -> SettlementOutcomeRecordVersion {
        self.record_version
    }

    /// Borrows the holder-scoped [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the top-level `SagaRun` [`StageIdempotencyKey`].
    #[must_use]
    pub const fn run_key(&self) -> StageIdempotencyKey {
        self.run_key
    }

    /// Returns the authoritative monotonic [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// Returns the checkpoint update Unix timestamp in milliseconds.
    #[must_use]
    pub const fn updated_at_unix_millis(&self) -> u64 {
        self.updated_at_unix_millis
    }

    /// Returns the current [`SagaRunLifecycleState`].
    #[must_use]
    pub const fn lifecycle_state(&self) -> SagaRunLifecycleState {
        self.lifecycle_state
    }

    /// Returns the current [`SagaEscalationState`].
    #[must_use]
    pub const fn escalation_state(&self) -> SagaEscalationState {
        self.escalation_state
    }

    /// Borrows the ordered [`SagaStageProgressEntry`] slice.
    #[must_use]
    pub fn compensable_stages(&self) -> &[SagaStageProgressEntry] {
        &self.compensable_stages
    }
}
