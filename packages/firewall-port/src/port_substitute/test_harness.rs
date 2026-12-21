//! Synchronous ready-future poller, `tracing` telemetry capture subscriber, and reusable fixture builders for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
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
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallIdentifier,
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallRuleBaseFormOverrides,
    FirewallRuleFormDescriptor, build_firewall_member_declaration, build_firewall_rule_base_form,
};

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
    fn event(&self, _event: &Event<'_>) {}
    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

fn ensure_global_idle_subscriber() {
    static GLOBAL_IDLE_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = GLOBAL_IDLE_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
}

/// Polls an immediately ready [`Future`] to completion without wall-clock sleeps.
pub(super) fn block_on_ready<F: Future>(future: F) -> F::Output {
    ensure_global_idle_subscriber();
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

/// Captured span or event telemetry record for secret-free `tracing` assertions.
#[derive(Clone, Debug)]
pub(super) struct CapturedRecord {
    pub(super) name: String,
    pub(super) level: Level,
    pub(super) fields: BTreeMap<String, String>,
}

/// Thread-safe in-memory `tracing::Subscriber` capturing `firewall_port.port_substitute.invoke` spans and events.
#[derive(Clone, Default)]
pub(super) struct CapturingTracingSubscriber {
    pub(super) spans: Arc<Mutex<Vec<CapturedRecord>>>,
    pub(super) events: Arc<Mutex<Vec<CapturedRecord>>>,
}

struct FieldCollector {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }
}

impl Subscriber for CapturingTracingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut collector = FieldCollector {
            fields: BTreeMap::new(),
        };
        span.record(&mut collector);
        let mut guard = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(CapturedRecord {
            name: span.metadata().name().to_owned(),
            level: *span.metadata().level(),
            fields: collector.fields,
        });
        Id::from_u64(u64::try_from(guard.len()).unwrap_or(1_u64))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector {
            fields: BTreeMap::new(),
        };
        event.record(&mut collector);
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(CapturedRecord {
            name: event.metadata().name().to_owned(),
            level: *event.metadata().level(),
            fields: collector.fields,
        });
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn with_captured_telemetry<T>(
    subscriber: &CapturingTracingSubscriber,
    run: impl FnOnce() -> T,
) -> T {
    let _guard = TELEMETRY_CAPTURE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    ensure_global_idle_subscriber();
    let output = tracing::subscriber::with_default(subscriber.clone(), || {
        tracing::callsite::rebuild_interest_cache();
        run()
    });
    tracing::callsite::rebuild_interest_cache();
    output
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
