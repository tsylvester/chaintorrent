//! Synchronous ready-future poller and reusable fixture builders for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_declaration, build_idempotency_store_plan_params,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallIdentifier,
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallRuleBaseFormOverrides,
    FirewallRuleFormDescriptor, build_firewall_member_declaration, build_firewall_rule_base_form,
};

/// Polls an immediately ready [`Future`] to completion without wall-clock sleeps.
pub(super) fn block_on_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match Pin::as_mut(&mut pinned).poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => {
            panic!("port_substitute test future returned Pending on synchronous harness")
        }
    }
}

pub(super) struct WiredStoreSubstitute {
    pub(super) store_substitute: IdempotencyStorePortSubstitute,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
}

pub(super) fn build_wired_store_substitute(initial_unix_millis: u64) -> WiredStoreSubstitute {
    let store_declaration = build_idempotency_store_declaration(Default::default());
    let store_plan_params =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default());
    let store_substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_declaration.clone()),
            initial_unix_millis: Some(initial_unix_millis),
            confined_namespace: Some(Some(store_plan_params.namespace().clone())),
            ..Default::default()
        },
    );
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_declaration,
                port: Arc::new(store_substitute.clone()),
            },
        )]),
    };
    WiredStoreSubstitute {
        store_substitute,
        store_deps,
        store_plan_params,
    }
}

pub(super) fn build_rich_member_declaration(
    identifier: FirewallIdentifier,
) -> FirewallMemberDeclaration {
    let mut forms = BTreeSet::new();
    for mode in [
        FirewallPortSelectionMode::ExplicitPort,
        FirewallPortSelectionMode::Random,
        FirewallPortSelectionMode::ExplicitRange,
    ] {
        for mapping in [
            FirewallPortMappingPolicy::On,
            FirewallPortMappingPolicy::Off,
        ] {
            let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
                platform: Some(identifier),
                port_selection_mode: Some(mode),
                port_mapping: Some(mapping),
                ..Default::default()
            });
            forms.insert(FirewallRuleFormDescriptor::ApplyConsentedRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            });
            forms.insert(FirewallRuleFormDescriptor::ApplyConsentedRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
            });
            forms.insert(FirewallRuleFormDescriptor::QueryRuleState {
                base,
                consent_policy: FirewallConsentPolicy::Prompt,
            });
            forms.insert(FirewallRuleFormDescriptor::QueryRuleState {
                base,
                consent_policy: FirewallConsentPolicy::PreConsented,
            });
            forms.insert(FirewallRuleFormDescriptor::CompensateRule {
                base,
                consent_policy: FirewallConsentPolicy::Prompt,
            });
            forms.insert(FirewallRuleFormDescriptor::CompensateRule {
                base,
                consent_policy: FirewallConsentPolicy::PreConsented,
            });
            forms.insert(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            });
            forms.insert(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
            });
        }
    }
    build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
        identifier: Some(identifier),
        accepted_rule_forms: Some(forms),
        ..Default::default()
    })
}
