//! Shared unit-test fixtures for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallIdentifier, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind, FirewallOperationKind,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
    FirewallPortSelectionMode, FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleBaseForm,
    FirewallRuleFormDescriptor, FirewallRuleLabel, FirewallRuleLabelConstructorParams,
    FirewallRuleSpec, FirewallRuleSpecConstructorParams, FirewallStageEffectMode,
    FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams, FirewallTransportProtocol,
};
use firewall_port::port_substitute::FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationConstructorParamsOverrides,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView,
};

use crate::declaration::{LinuxFirewallDeclarationOverrides, build_linux_firewall_declaration};
use crate::settings::{
    LinuxFirewallCallDeadline, LinuxFirewallCallDeadlineConstructorParams,
    LinuxFirewallSettingsOverrides, build_linux_firewall_settings,
};

use super::backend::backend_to_kind;
use super::backend_in_memory::{InMemoryDriverMode, InMemoryLinuxFirewallDriver};
use super::interface::LinuxFirewallAdapter;
use super::mock::{
    LinuxFirewallAdapterConstructorParamsOverrides, build_linux_firewall_adapter_constructor_params,
};

pub(super) const TEST_INITIAL_TS: u64 = 1_700_000_000_000_u64;

pub(super) fn run_async<F: std::future::Future>(start_paused: bool, fut: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(start_paused)
        .build()
        .ok()
        .unwrap_or_else(|| unreachable!("current-thread test runtime builds"));
    runtime.block_on(fut)
}

pub(super) fn make_store_plan_params() -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
            namespace: "linux.firewall.test".to_owned(),
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid test namespace")),
        timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000,
            retention_duration_millis: 60_000,
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid test timing policy")),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

pub(super) fn make_store_deps(
    plan_params: &IdempotencyStorePlanParams,
) -> (IdempotencyStoreCallDeps, IdempotencyStorePortSubstitute) {
    let store_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let wrapping_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x5B_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES]),
    });
    let factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
            declaration: store_decl.clone(),
            default_initial_unix_millis: TEST_INITIAL_TS,
            wrapping_key,
        },
    )
    .ok()
    .unwrap_or_else(|| unreachable!("valid store factory"));
    let sub = IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
        factory,
        initial_state: IdempotencyStoreSubstituteState::Healthy,
        initial_unix_millis: NonZeroU64::new(TEST_INITIAL_TS)
            .unwrap_or_else(|| unreachable!("non-zero test ts")),
        confined_namespace: Some(plan_params.namespace().clone()),
    });
    let deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            store_decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(sub.clone()),
            },
        )]),
    };
    (deps, sub)
}

pub(super) fn make_adapter_with_mode(
    mode: InMemoryDriverMode,
    deadline_millis: u64,
) -> (
    LinuxFirewallAdapter,
    IdempotencyStorePortSubstitute,
    InMemoryLinuxFirewallDriver,
) {
    let store_plan = make_store_plan_params();
    let (store_deps, store_sub) = make_store_deps(&store_plan);
    let call_deadline =
        LinuxFirewallCallDeadline::try_new(LinuxFirewallCallDeadlineConstructorParams {
            millis: deadline_millis,
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid test deadline"));
    let settings = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        call_deadline: Some(call_deadline),
        ..LinuxFirewallSettingsOverrides::default()
    });
    let decl = build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides {
        settings: Some(settings),
        ..LinuxFirewallDeclarationOverrides::default()
    });
    let driver = InMemoryLinuxFirewallDriver::new(backend_to_kind(decl.backend()), mode);
    let params = build_linux_firewall_adapter_constructor_params(
        store_deps,
        LinuxFirewallAdapterConstructorParamsOverrides {
            declaration: Some(decl),
            store_plan_params: Some(store_plan),
            initial_unix_millis: Some(TEST_INITIAL_TS),
            ..LinuxFirewallAdapterConstructorParamsOverrides::default()
        },
    );
    let adapter = LinuxFirewallAdapter::try_new_with_driver(params, Arc::new(driver.clone()))
        .ok()
        .unwrap_or_else(|| unreachable!("valid test adapter"));
    (adapter, store_sub, driver)
}

pub(super) fn make_stage_key_with_scope(
    scope_kind: IdempotencyScopeKind,
    tag: u8,
    ts: u64,
) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: ts,
    })
    .ok()
    .unwrap_or_else(|| unreachable!("valid test stage key"))
}

pub(super) fn make_stage_key(tag: u8, ts: u64) -> StageIdempotencyKey {
    make_stage_key_with_scope(IdempotencyScopeKind::StageExecution, tag, ts)
}

pub(super) fn make_nonce(fill: u8) -> FirewallPresenceNonce {
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
        nonce_bytes: vec![fill; FIREWALL_PRESENCE_NONCE_BYTES],
    })
    .ok()
    .unwrap_or_else(|| unreachable!("valid test nonce"))
}

pub(super) fn make_plan_and_spec(
    operation: FirewallOperationKind,
    effect_mode: FirewallStageEffectMode,
    port: u16,
    label: &str,
) -> (FirewallStagePlanParams, FirewallRuleSpec) {
    let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: port,
        end_port: port,
    })
    .ok()
    .unwrap_or_else(|| unreachable!("valid test port range"));
    let plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind: operation,
        effect_mode,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        port_range,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::On,
        consent_policy: FirewallConsentPolicy::Prompt,
        privilege_scope: FirewallPrivilegeScope::ElevatedSystemRule,
    })
    .ok()
    .unwrap_or_else(|| unreachable!("valid test stage plan"));
    let base = FirewallRuleBaseForm {
        platform: FirewallIdentifier::Linux,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::On,
        privilege_scope: FirewallPrivilegeScope::ElevatedSystemRule,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let rule_form = match operation {
        FirewallOperationKind::ApplyRule => FirewallRuleFormDescriptor::ApplyConsentedRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        FirewallOperationKind::QueryRule => FirewallRuleFormDescriptor::QueryRuleState {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallOperationKind::CompensateRule => FirewallRuleFormDescriptor::CompensateRule {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallOperationKind::FinalizeRule => {
            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            }
        }
    };
    let spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: label.to_owned(),
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid test rule label")),
        rule_form,
        port_range,
        interface_target: FirewallInterfaceTarget::try_new(
            FirewallInterfaceTargetConstructorParams {
                target: FirewallInterfaceTargetKind::AllInterfaces,
            },
        )
        .ok()
        .unwrap_or_else(|| unreachable!("valid test interface target")),
        authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x24_u8; 20],
            }),
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid test principal")),
    })
    .ok()
    .unwrap_or_else(|| unreachable!("valid test rule spec"));
    (plan, spec)
}
