//! [`RedirectPortSubstituteSubjectFactory`] and [`RedirectPortSubstituteContractDriver`] implementations for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStorePlanParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};

use crate::declaration::RedirectMemberDeclaration;
use crate::error::{
    RedirectError, RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
};

use super::interface::{
    AdvanceRedirectContractClockParams, AdvanceRedirectContractClockPayload,
    AdvanceRedirectContractClockReturn, AdvanceRedirectSubstituteClockParams,
    AdvanceRedirectSubstituteClockPayload, IRedirectPortContractDriver,
    IRedirectPortContractSubjectFactory, InjectRedirectHostDriftParams,
    InjectRedirectHostDriftPayload, InjectRedirectHostDriftReturn,
    PrepareRedirectPortContractSubjectParams, PrepareRedirectPortContractSubjectPayload,
    PrepareRedirectPortContractSubjectReturn, PreparedRedirectPortContractSubject,
    RedirectPortSubstitute, RedirectPortSubstituteContractDriver,
    RedirectPortSubstituteSubjectFactory, RedirectPortSubstituteSubjectFactoryConstructorParams,
    RedirectPortSubstituteSubjectFactoryTryNewReturn, RedirectSubstituteSetupError,
    RedirectSubstituteState, SeedRedirectHostConfigParams, SeedRedirectHostConfigPayload,
    SimulateRedirectConfigDriftParams, SimulateRedirectConfigDriftPayload,
};
use super::setup_and_control::{new_empty_host_state, validate_timestamp_and_digest_key};

impl RedirectPortSubstituteSubjectFactory {
    /// Validates timestamp, digest key, and inner [`IdempotencyStoreSubstituteSubjectFactory`] wrapping key ahead of allocating the factory.
    pub fn try_new(
        params: RedirectPortSubstituteSubjectFactoryConstructorParams,
    ) -> RedirectPortSubstituteSubjectFactoryTryNewReturn {
        let nonzero_ts = validate_timestamp_and_digest_key(
            params.default_initial_unix_millis,
            &params.digest_key,
        )?;
        let store_factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
                declaration: params.store_declaration,
                default_initial_unix_millis: nonzero_ts.get(),
                wrapping_key: params.store_wrapping_key,
            },
        )
        .map_err(RedirectSubstituteSetupError::StoreSetup)?;
        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis: nonzero_ts,
            digest_key: params.digest_key,
            store_plan_params: params.store_plan_params,
            store_factory,
        })
    }

    /// Borrows the validated [`RedirectMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &RedirectMemberDeclaration {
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

    /// Borrows the validated backing [`IdempotencyStoreDeclaration`].
    #[must_use]
    pub const fn store_declaration(&self) -> &IdempotencyStoreDeclaration {
        self.store_factory.declaration()
    }

    /// Borrows the holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn store_plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.store_plan_params
    }
}

impl IRedirectPortContractSubjectFactory for RedirectPortSubstituteSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareRedirectPortContractSubjectParams,
        payload: PrepareRedirectPortContractSubjectPayload,
    ) -> PrepareRedirectPortContractSubjectReturn {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(Box::new(RedirectError::from_pre_effect_member(
                RedirectPreEffectMemberErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    member_source: Box::new(RedirectSubstituteSetupError::ZeroInitialTimestamp),
                    unconsumed_single_use: None,
                },
            )));
        };
        let store_declaration = self.store_factory.declaration().clone();
        let store_member = store_declaration.identifier();
        let store_substitute =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: self.store_factory.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
                confined_namespace: None,
            });
        let idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_member,
                IdempotencyStoreRegisteredMember {
                    declaration: store_declaration,
                    port: Arc::new(store_substitute.clone()),
                },
            )]),
        };
        let redirect_substitute = RedirectPortSubstitute {
            declaration: self.declaration.clone(),
            digest_key: self.digest_key.clone(),
            idempotency_store: idempotency_store.clone(),
            store_member,
            store_plan_params: self.store_plan_params.clone(),
            backing_store_substitute: Some(store_substitute.clone()),
            shared_state: Arc::new(Mutex::new(new_empty_host_state(
                RedirectSubstituteState::Healthy,
                nonzero_ts.get(),
            ))),
        };
        for initial_cfg in payload.initial_host_configs {
            let _ = redirect_substitute
                .seed_host_config(
                    SeedRedirectHostConfigParams {
                        scope: initial_cfg.scope,
                        scoped_binding_form: initial_cfg.scoped_binding_form,
                        prior_config_root_form: initial_cfg.prior_config_root_form,
                    },
                    SeedRedirectHostConfigPayload {
                        scoped_binding: initial_cfg.scoped_binding,
                        prior_baseline: initial_cfg.prior_baseline,
                    },
                )
                .map_err(|control_err| {
                    Box::new(RedirectError::from_pre_effect_member(
                        RedirectPreEffectMemberErrorParams {
                            disposition: RedirectPreEffectDisposition::ValueRefusal,
                            member_source: Box::new(control_err),
                            unconsumed_single_use: None,
                        },
                    ))
                })?;
        }
        let driver = Arc::new(RedirectPortSubstituteContractDriver {
            redirect_substitute: redirect_substitute.clone(),
            store_substitute,
        });
        Ok(PreparedRedirectPortContractSubject {
            declaration: self.declaration.clone(),
            port: Arc::new(redirect_substitute),
            idempotency_store,
            store_member,
            store_plan_params: self.store_plan_params.clone(),
            current_unix_millis: nonzero_ts.get(),
            driver,
        })
    }
}

impl IRedirectPortContractDriver for RedirectPortSubstituteContractDriver {
    fn advance_subject_clock(
        &self,
        params: AdvanceRedirectContractClockParams,
        _payload: AdvanceRedirectContractClockPayload,
    ) -> AdvanceRedirectContractClockReturn {
        let _store_handle = &self.store_substitute;
        self.redirect_substitute
            .advance_virtual_clock(
                AdvanceRedirectSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceRedirectSubstituteClockPayload,
            )
            .map(|adv| adv.current_unix_millis)
            .map_err(|control_err| {
                Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        member_source: Box::new(control_err),
                        unconsumed_single_use: None,
                    },
                ))
            })
    }

    fn inject_host_config_drift(
        &self,
        params: InjectRedirectHostDriftParams,
        payload: InjectRedirectHostDriftPayload,
    ) -> InjectRedirectHostDriftReturn {
        self.redirect_substitute
            .simulate_config_drift(
                SimulateRedirectConfigDriftParams {
                    scope: params.scope,
                    scoped_binding_form: params.scoped_binding_form,
                    drifted_root_form: params.drifted_root_form,
                    drift_seed: params.drift_seed,
                },
                SimulateRedirectConfigDriftPayload {
                    scoped_binding: payload.scoped_binding,
                    replacement_passthrough_count: None,
                },
            )
            .map(|injected| injected.drifted_config_root)
            .map_err(|control_err| {
                Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::ValueRefusal,
                        member_source: Box::new(control_err),
                        unconsumed_single_use: None,
                    },
                ))
            })
    }
}
