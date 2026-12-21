//! [`CredentialStoreSubstituteSubjectFactory`] implementation and [`ICredentialStorePortContractSubjectFactory`] / [`ICredentialStorePortContractClock`] trait implementations for [`super`].

use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteSubjectFactory;

use crate::call::PreSeededActiveSlotsMap;
use crate::declaration::{CredentialStoreDeclaration, CredentialStoreOperationKind};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectMemberErrorParams,
};

use super::interface::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    AdvanceCredentialStoreContractClockReturn, AdvanceCredentialStoreSubstituteClockParams,
    AdvanceCredentialStoreSubstituteClockPayload, CredentialStorePortSubstitute,
    CredentialStoreSubstituteFromFactoryParams, CredentialStoreSubstituteSetupError,
    CredentialStoreSubstituteState, CredentialStoreSubstituteSubjectFactory,
    CredentialStoreSubstituteSubjectFactoryConstructorParams,
    CredentialStoreSubstituteSubjectFactoryTryNewReturn, ICredentialStorePortContractClock,
    ICredentialStorePortContractSubjectFactory, PrepareCredentialStoreContractSubjectParams,
    PrepareCredentialStoreContractSubjectPayload, PrepareCredentialStoreContractSubjectReturn,
    PreparedCredentialStoreContractSubject, ScopeCredentialStoreSubstituteParams,
    ScopeCredentialStoreSubstitutePayload,
};
use super::setup_and_control::{
    is_read_only_load_declaration, validate_backing_idempotency_store, validate_outcome_version,
    validate_timestamp_and_seal_key,
};

impl CredentialStoreSubstituteSubjectFactory {
    /// Validates timestamp, non-zero `32`-byte master seal key, outcome record version, and backing `idempotency-store-port` wiring, then constructs a validated subject factory.
    pub fn try_new(
        params: CredentialStoreSubstituteSubjectFactoryConstructorParams,
    ) -> CredentialStoreSubstituteSubjectFactoryTryNewReturn {
        let nonzero_ts = validate_timestamp_and_seal_key(
            params.default_initial_unix_millis,
            &params.keystore_master_seal_key,
        )?;
        validate_outcome_version(&params.declaration, params.outcome_record_version)?;
        validate_backing_idempotency_store(
            params.idempotency_store_factory.declaration(),
            &params.idempotency_store_params,
            params.outcome_record_version,
        )?;
        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis: nonzero_ts,
            keystore_master_seal_key: params.keystore_master_seal_key,
            idempotency_store_factory: params.idempotency_store_factory,
            idempotency_store_params: params.idempotency_store_params,
            outcome_record_version: params.outcome_record_version,
        })
    }

    /// Borrows the validated [`CredentialStoreDeclaration`] shared across prepared subjects.
    #[must_use]
    pub const fn declaration(&self) -> &CredentialStoreDeclaration {
        &self.declaration
    }

    /// Returns the default initial virtual-clock Unix timestamp in milliseconds (`>= 1`).
    #[must_use]
    pub const fn default_initial_unix_millis(&self) -> u64 {
        self.default_initial_unix_millis.get()
    }

    /// Returns the default initial virtual-clock timestamp as [`NonZeroU64`].
    #[must_use]
    pub const fn default_initial_nonzero_unix_millis(&self) -> NonZeroU64 {
        self.default_initial_unix_millis
    }

    /// Borrows the validated backing [`IdempotencyStoreSubstituteSubjectFactory`].
    #[must_use]
    pub const fn idempotency_store_factory(&self) -> &IdempotencyStoreSubstituteSubjectFactory {
        &self.idempotency_store_factory
    }

    /// Borrows the backing [`IdempotencyStoreCallParams`].
    #[must_use]
    pub const fn idempotency_store_params(&self) -> &IdempotencyStoreCallParams {
        &self.idempotency_store_params
    }

    /// Returns the additive [`SettlementOutcomeRecordVersion`] bound to this factory.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }
}

impl ICredentialStorePortContractSubjectFactory for CredentialStoreSubstituteSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCredentialStoreContractSubjectParams,
        _payload: PrepareCredentialStoreContractSubjectPayload,
    ) -> PrepareCredentialStoreContractSubjectReturn {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(CredentialStoreError::new_pre_effect_member_source(
                PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    member_identifier: self.declaration.identifier(),
                    source: Box::new(CredentialStoreSubstituteSetupError::ZeroInitialTimestamp),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            ));
        };
        let unconfined = CredentialStorePortSubstitute::from_subject_factory(
            CredentialStoreSubstituteFromFactoryParams {
                factory: self.clone(),
                initial_state: CredentialStoreSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
            },
        );
        let substitute = match params.confined_holder_scope {
            Some(confined_holder_scope) => unconfined
                .scope_to_holder(
                    ScopeCredentialStoreSubstituteParams {
                        confined_holder_scope,
                    },
                    ScopeCredentialStoreSubstitutePayload {},
                )
                .map_err(|control_err| {
                    CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                        member_identifier: self.declaration.identifier(),
                        source: Box::new(control_err),
                        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                    })
                })?,
            None => unconfined,
        };
        let effective_declaration = substitute.effective_declaration();
        let pre_seeded_active_slots = if is_read_only_load_declaration(&effective_declaration) {
            substitute.seed_read_only_active_slots()
        } else {
            PreSeededActiveSlotsMap::new()
        };
        let idempotency_store_deps = substitute.idempotency_store_deps();
        let idempotency_store_params = substitute.idempotency_store_params().clone();
        let outcome_record_version = substitute.outcome_record_version();
        let clock_driver = Arc::new(substitute.clone());
        Ok(PreparedCredentialStoreContractSubject {
            declaration: effective_declaration,
            port: Arc::new(substitute),
            idempotency_store_deps,
            idempotency_store_params,
            outcome_record_version,
            current_unix_millis: nonzero_ts.get(),
            pre_seeded_active_slots,
            clock_driver,
        })
    }
}

impl ICredentialStorePortContractClock for CredentialStorePortSubstitute {
    fn advance_subject_clock(
        &self,
        params: AdvanceCredentialStoreContractClockParams,
        _payload: AdvanceCredentialStoreContractClockPayload,
    ) -> AdvanceCredentialStoreContractClockReturn {
        match self.advance_virtual_clock(
            AdvanceCredentialStoreSubstituteClockParams {
                delta_millis: params.delta_millis,
            },
            AdvanceCredentialStoreSubstituteClockPayload {},
        ) {
            Ok(advanced) => Ok(advanced.current_unix_millis),
            Err(control_err) => Err(CredentialStoreError::new_pre_effect_member_source(
                PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    member_identifier: self.declaration.identifier(),
                    source: Box::new(control_err),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            )),
        }
    }
}
