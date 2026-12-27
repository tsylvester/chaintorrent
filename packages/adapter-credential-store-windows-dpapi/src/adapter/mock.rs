//! Reusable `test-support` builders and [`WindowsDpapiContractSubjectFactory`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use credential_store_port::call::PreSeededActiveSlotsMap;
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreOperationKind,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectMemberErrorParams,
};
use credential_store_port::port_substitute::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    AdvanceCredentialStoreContractClockReturn, ICredentialStorePortContractClock,
    ICredentialStorePortContractSubjectFactory, PrepareCredentialStoreContractSubjectParams,
    PrepareCredentialStoreContractSubjectPayload, PrepareCredentialStoreContractSubjectReturn,
    PreparedCredentialStoreContractSubject,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload, SubstituteFromFactoryParams,
    build_advance_substitute_clock_payload, build_idempotency_store_port_substitute,
    build_idempotency_store_substitute_subject_factory,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, build_principal_id,
};

use crate::declaration::{
    BuildWindowsDpapiDeclarationPayloadOverrides, WINDOWS_DPAPI_IDENTIFIER,
    WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION, build_windows_dpapi_declaration,
    build_windows_dpapi_declaration_deps, build_windows_dpapi_declaration_params,
    build_windows_dpapi_declaration_payload,
};
use crate::settings::{
    WindowsDpapiSettings, WindowsDpapiSettingsOverrides, build_windows_dpapi_settings,
};

use super::interface::{
    ScopeWindowsDpapiAdapterParams, ScopeWindowsDpapiAdapterPayload,
    WindowsDpapiAdapterConstructorParams, WindowsDpapiCredentialStoreAdapter,
};

fn build_default_idempotency_store_params() -> IdempotencyStoreCallParams {
    IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(Default::default()),
            timing_policy: build_retention_and_lease_policy(Default::default()),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        }),
    }
}

fn build_store_deps_from_substitute(
    substitute: &IdempotencyStorePortSubstitute,
    identifier: IdempotencyStoreIdentifier,
) -> IdempotencyStoreCallDeps {
    let snapshot = substitute.inspect_snapshot(
        InspectSubstituteSnapshotParams {
            namespace_filter: None,
        },
        InspectSubstituteSnapshotPayload,
    );
    IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            identifier,
            IdempotencyStoreRegisteredMember {
                declaration: snapshot.declaration,
                port: Arc::new(substitute.clone()),
            },
        )]),
    }
}

fn build_default_declaration(settings: &WindowsDpapiSettings) -> CredentialStoreDeclaration {
    let payload =
        build_windows_dpapi_declaration_payload(BuildWindowsDpapiDeclarationPayloadOverrides {
            settings: Some(settings.clone()),
            authorized_principals: None,
        });
    match build_windows_dpapi_declaration(
        &build_windows_dpapi_declaration_deps(),
        build_windows_dpapi_declaration_params(),
        payload,
    ) {
        Ok(decl) => decl,
        Err(_) => {
            let fallback_settings =
                build_windows_dpapi_settings(WindowsDpapiSettingsOverrides::default());
            let fallback_payload = build_windows_dpapi_declaration_payload(
                BuildWindowsDpapiDeclarationPayloadOverrides {
                    settings: Some(fallback_settings),
                    authorized_principals: None,
                },
            );
            match build_windows_dpapi_declaration(
                &build_windows_dpapi_declaration_deps(),
                build_windows_dpapi_declaration_params(),
                fallback_payload,
            ) {
                Ok(decl) => decl,
                Err(_) => unreachable_valid_declaration(),
            }
        }
    }
}

fn unreachable_valid_declaration() -> CredentialStoreDeclaration {
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let holder_scope =
        match CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: crate::settings::DEFAULT_KEYSTORE_NAMESPACE.to_owned(),
            authorized_principals: BTreeSet::from([principal]),
        }) {
            Ok(scope) => scope,
            Err(_) => credential_store_port::declaration::build_credential_store_holder_scope(
                Default::default(),
            ),
        };
    CredentialStoreDeclaration::new_cohesive_adapter(
        credential_store_port::declaration::CohesiveCredentialStoreDeclarationParams {
            identifier: WINDOWS_DPAPI_IDENTIFIER,
            holder_scope,
            primary_wrapping_key_width:
                crate::declaration::WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH,
            additional_wrapping_key_widths: BTreeSet::from(
                crate::declaration::WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
            ),
            crash_repetition_policy: crate::declaration::WINDOWS_DPAPI_CRASH_REPETITION_POLICY,
            post_effect_refusal_capability:
                crate::declaration::WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY,
            primary_outcome_record_version: WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
            additional_outcome_record_versions: BTreeSet::new(),
        },
    )
}

/// Optional field overrides for [`build_windows_dpapi_adapter_constructor_params`] and [`build_windows_dpapi_credential_store_adapter`].
#[derive(Default)]
pub struct WindowsDpapiAdapterConstructorParamsOverrides {
    /// Optional replacement [`WindowsDpapiSettings`].
    pub settings: Option<WindowsDpapiSettings>,
    /// Optional replacement [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store_deps: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional explicit `Option<CredentialStoreHolderScope>` (`Some(None)` clears confinement).
    pub confined_holder_scope: Option<Option<CredentialStoreHolderScope>>,
}

/// Builds valid [`WindowsDpapiAdapterConstructorParams`] wired to a fresh deterministic [`IdempotencyStorePortSubstitute`].
#[must_use]
pub fn build_windows_dpapi_adapter_constructor_params(
    overrides: WindowsDpapiAdapterConstructorParamsOverrides,
) -> WindowsDpapiAdapterConstructorParams {
    let settings = overrides
        .settings
        .unwrap_or_else(|| build_windows_dpapi_settings(WindowsDpapiSettingsOverrides::default()));
    let declaration = overrides
        .declaration
        .unwrap_or_else(|| build_default_declaration(&settings));
    let idempotency_store_params = overrides
        .idempotency_store_params
        .unwrap_or_else(build_default_idempotency_store_params);
    let idempotency_store_deps = overrides.idempotency_store_deps.unwrap_or_else(|| {
        let store_sub = build_idempotency_store_port_substitute(Default::default());
        build_store_deps_from_substitute(&store_sub, idempotency_store_params.identifier)
    });
    let outcome_record_version = overrides
        .outcome_record_version
        .unwrap_or(WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION);
    let confined_holder_scope = overrides.confined_holder_scope.unwrap_or(None);
    WindowsDpapiAdapterConstructorParams {
        settings,
        declaration,
        idempotency_store_deps,
        idempotency_store_params,
        outcome_record_version,
        confined_holder_scope,
    }
}

/// Optional field overrides for [`build_scope_windows_dpapi_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeWindowsDpapiAdapterParamsOverrides {
    /// Optional replacement confining [`CredentialStoreHolderScope`].
    pub confined_holder_scope: Option<CredentialStoreHolderScope>,
}

/// Builds valid [`ScopeWindowsDpapiAdapterParams`] matching the default single-holder Windows DPAPI scope.
#[must_use]
pub fn build_scope_windows_dpapi_adapter_params(
    overrides: ScopeWindowsDpapiAdapterParamsOverrides,
) -> ScopeWindowsDpapiAdapterParams {
    let confined_holder_scope = overrides.confined_holder_scope.unwrap_or_else(|| {
        let default_settings =
            build_windows_dpapi_settings(WindowsDpapiSettingsOverrides::default());
        build_default_declaration(&default_settings)
            .holder_scope()
            .clone()
    });
    ScopeWindowsDpapiAdapterParams {
        confined_holder_scope,
    }
}

/// Optional field overrides for [`build_scope_windows_dpapi_adapter_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeWindowsDpapiAdapterPayloadOverrides {}

/// Builds the fieldless [`ScopeWindowsDpapiAdapterPayload`].
#[must_use]
pub const fn build_scope_windows_dpapi_adapter_payload(
    _overrides: ScopeWindowsDpapiAdapterPayloadOverrides,
) -> ScopeWindowsDpapiAdapterPayload {
    ScopeWindowsDpapiAdapterPayload {}
}

/// Builds a valid [`WindowsDpapiCredentialStoreAdapter`] from overrides without panicking.
#[must_use]
pub fn build_windows_dpapi_credential_store_adapter(
    overrides: WindowsDpapiAdapterConstructorParamsOverrides,
) -> WindowsDpapiCredentialStoreAdapter {
    let params = build_windows_dpapi_adapter_constructor_params(overrides);
    match WindowsDpapiCredentialStoreAdapter::try_new(params) {
        Ok(adapter) => adapter,
        Err(_) => {
            let defaults = build_windows_dpapi_adapter_constructor_params(
                WindowsDpapiAdapterConstructorParamsOverrides::default(),
            );
            WindowsDpapiCredentialStoreAdapter::new_fallback_from_validated_parts(defaults)
        }
    }
}

struct WindowsDpapiContractClock {
    store_substitute: IdempotencyStorePortSubstitute,
}

impl ICredentialStorePortContractClock for WindowsDpapiContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvanceCredentialStoreContractClockParams,
        _payload: AdvanceCredentialStoreContractClockPayload,
    ) -> AdvanceCredentialStoreContractClockReturn {
        match self.store_substitute.advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: params.delta_millis,
            },
            build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
        ) {
            Ok(advanced) => Ok(advanced.current_unix_millis),
            Err(control_err) => Err(CredentialStoreError::new_pre_effect_member_source(
                PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    member_identifier: WINDOWS_DPAPI_IDENTIFIER,
                    source: Box::new(control_err),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            )),
        }
    }
}

/// Subject factory implementing [`ICredentialStorePortContractSubjectFactory`] over [`WindowsDpapiCredentialStoreAdapter`] and [`IdempotencyStoreSubstituteSubjectFactory`].
#[derive(Clone, Debug)]
pub struct WindowsDpapiContractSubjectFactory {
    /// Validated Windows DPAPI settings shared across prepared contract subjects.
    pub settings: WindowsDpapiSettings,
    /// Validated cohesive [`CredentialStoreDeclaration`] bound to [`WINDOWS_DPAPI_IDENTIFIER`].
    pub declaration: CredentialStoreDeclaration,
    /// Backing [`IdempotencyStoreSubstituteSubjectFactory`] constructing isolated store substitutes per check.
    pub idempotency_store_factory: IdempotencyStoreSubstituteSubjectFactory,
    /// Backing [`IdempotencyStoreCallParams`] matching `idempotency_store_factory`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive [`SettlementOutcomeRecordVersion`] supported by `declaration`.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

impl WindowsDpapiContractSubjectFactory {
    /// Builds a valid multi-principal [`WindowsDpapiContractSubjectFactory`] ready for `run_credential_store_port_contract`.
    #[must_use]
    pub fn with_default_two_principals() -> Self {
        let principal_a = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x11_u8; 20],
            })),
        });
        let principal_b = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x22_u8; 20],
            })),
        });
        let settings = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides {
            max_authorized_principals: Some(2_usize),
            ..WindowsDpapiSettingsOverrides::default()
        });
        let declaration = match build_windows_dpapi_declaration(
            &build_windows_dpapi_declaration_deps(),
            build_windows_dpapi_declaration_params(),
            build_windows_dpapi_declaration_payload(BuildWindowsDpapiDeclarationPayloadOverrides {
                settings: Some(settings.clone()),
                authorized_principals: Some(BTreeSet::from([principal_a, principal_b])),
            }),
        ) {
            Ok(decl) => decl,
            Err(_) => build_default_declaration(&settings),
        };
        let idempotency_store_factory = build_idempotency_store_substitute_subject_factory(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides::default(),
        );
        let idempotency_store_params = build_default_idempotency_store_params();
        Self {
            settings,
            declaration,
            idempotency_store_factory,
            idempotency_store_params,
            outcome_record_version: WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
        }
    }
}

impl ICredentialStorePortContractSubjectFactory for WindowsDpapiContractSubjectFactory {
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
                    member_identifier: WINDOWS_DPAPI_IDENTIFIER,
                    source: Box::new(
                        credential_store_port::port_substitute::CredentialStoreSubstituteSetupError::ZeroInitialTimestamp,
                    ),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            ));
        };
        let backing_store =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: self.idempotency_store_factory.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
                confined_namespace: None,
            });
        let idempotency_store_deps = build_store_deps_from_substitute(
            &backing_store,
            self.idempotency_store_params.identifier,
        );
        let adapter =
            WindowsDpapiCredentialStoreAdapter::try_new(WindowsDpapiAdapterConstructorParams {
                settings: self.settings.clone(),
                declaration: self.declaration.clone(),
                idempotency_store_deps: idempotency_store_deps.clone(),
                idempotency_store_params: self.idempotency_store_params.clone(),
                outcome_record_version: self.outcome_record_version,
                confined_holder_scope: params.confined_holder_scope,
            })
            .map_err(|setup_err| {
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    member_identifier: WINDOWS_DPAPI_IDENTIFIER,
                    source: Box::new(setup_err),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
            })?;
        let effective_declaration = adapter.effective_declaration();
        Ok(PreparedCredentialStoreContractSubject {
            declaration: effective_declaration,
            port: Arc::new(adapter),
            idempotency_store_deps,
            idempotency_store_params: self.idempotency_store_params.clone(),
            outcome_record_version: self.outcome_record_version,
            current_unix_millis: nonzero_ts.get(),
            pre_seeded_active_slots: PreSeededActiveSlotsMap::new(),
            clock_driver: Arc::new(WindowsDpapiContractClock {
                store_substitute: backing_store,
            }),
        })
    }
}
