//! Private `#[cfg(test)]` bounded future poller, process-global thread-routing `tracing::Subscriber` with RAII capture guard, and narrowed declaration helper for [`super`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Once;
use std::task::{Context, Poll, Waker};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingStageDeclaration,
    PairingStageDeclarationConstructorParamsOverrides, RecipientDeliverySecretForm,
    VerifiedAdmissionSettlementTier, build_pairing_stage_declaration,
};

const MAX_TEST_FUTURE_POLLS: u32 = 128;

/// Polls a pure-`std` future to completion in bounded steps using a no-op [`Waker`].
pub(super) fn poll_ready_once<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_TEST_FUTURE_POLLS {
        if let Poll::Ready(output) = Pin::as_mut(&mut future).poll(&mut cx) {
            return output;
        }
    }
    panic!("test future did not resolve within bounded polls");
}

/// Captured span or event record from the private process-global thread-routing `tracing::Subscriber`.
#[derive(Clone, Debug)]
pub(super) struct CapturedTraceRecord {
    pub(super) target_name: String,
    pub(super) fields: BTreeMap<String, String>,
}

/// Captured span and event records collected on the current thread while a [`TracingCaptureGuard`] was armed.
#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTraceOutput {
    pub(super) spans: Vec<CapturedTraceRecord>,
    pub(super) events: Vec<CapturedTraceRecord>,
}

#[derive(Default)]
struct ThreadTraceCapture {
    spans: Vec<CapturedTraceRecord>,
    events: Vec<CapturedTraceRecord>,
}

thread_local! {
    static ACTIVE_TRACE_CAPTURE: RefCell<Option<ThreadTraceCapture>> =
        const { RefCell::new(None) };
}

static INSTALL_GLOBAL_TRACING_ROUTER: Once = Once::new();

struct FieldCollector(BTreeMap<String, String>);

impl tracing::field::Visit for FieldCollector {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }
}

struct ThreadRoutingTracingSubscriber;

impl tracing::Subscriber for ThreadRoutingTracingSubscriber {
    fn register_callsite(
        &self,
        _metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::always()
    }

    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        ACTIVE_TRACE_CAPTURE.with(|cell| {
            if let Ok(mut slot) = cell.try_borrow_mut()
                && let Some(capture) = slot.as_mut()
            {
                let mut collector = FieldCollector(BTreeMap::new());
                span.record(&mut collector);
                capture.spans.push(CapturedTraceRecord {
                    target_name: span.metadata().name().to_owned(),
                    fields: collector.0,
                });
            }
        });
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        ACTIVE_TRACE_CAPTURE.with(|cell| {
            if let Ok(mut slot) = cell.try_borrow_mut()
                && let Some(capture) = slot.as_mut()
            {
                let mut collector = FieldCollector(BTreeMap::new());
                event.record(&mut collector);
                capture.events.push(CapturedTraceRecord {
                    target_name: event.metadata().name().to_owned(),
                    fields: collector.0,
                });
            }
        });
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

fn ensure_global_tracing_router() {
    INSTALL_GLOBAL_TRACING_ROUTER.call_once(|| {
        let _ = tracing::subscriber::set_global_default(ThreadRoutingTracingSubscriber);
    });
    tracing::callsite::rebuild_interest_cache();
}

/// Armed thread-local tracing capture guard that installs the process-global `Interest::always()` router, rebuilds callsite interest, and disarms and empties the thread-local store on drop.
pub(super) struct TracingCaptureGuard {
    armed: bool,
}

impl TracingCaptureGuard {
    /// Installs the process-global `Interest::always()` thread-routing subscriber once, rebuilds callsite interest caches, and arms capture on the current thread.
    pub(super) fn arm() -> Self {
        ensure_global_tracing_router();
        ACTIVE_TRACE_CAPTURE.with(|cell| {
            let mut slot = cell.borrow_mut();
            assert!(
                slot.is_none(),
                "TracingCaptureGuard cannot be nested on the same thread"
            );
            *slot = Some(ThreadTraceCapture::default());
        });
        Self { armed: true }
    }

    /// Disarms capture on the current thread and returns the captured spans and events.
    pub(super) fn finish(mut self) -> CapturedTraceOutput {
        self.armed = false;
        ACTIVE_TRACE_CAPTURE.with(|cell| {
            let captured = cell.borrow_mut().take().unwrap_or_default();
            CapturedTraceOutput {
                spans: captured.spans,
                events: captured.events,
            }
        })
    }
}

impl Drop for TracingCaptureGuard {
    fn drop(&mut self) {
        if self.armed {
            ACTIVE_TRACE_CAPTURE.with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut() {
                    let _ = slot.take();
                }
            });
        }
    }
}

/// Builds a narrowed single-combination `PairingStageDeclaration` for fast targeted contract tests.
pub(super) fn narrowed_single_suite_declaration(
    session_forms: BTreeSet<PairingSessionFormDescriptor>,
) -> PairingStageDeclaration {
    build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
        accepted_kem_suites: Some(BTreeSet::from([PairingKemSuite::PureMlKem1024])),
        accepted_commit_reveal_forms: Some(BTreeSet::from([
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
        ])),
        accepted_sas_confirmation_forms: Some(BTreeSet::from([
            PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
        ])),
        accepted_session_forms: Some(session_forms),
        accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
        accepted_pq_anchor_forms: Some(BTreeSet::from([
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ])),
        accepted_recipient_secret_forms: Some(BTreeSet::from([
            RecipientDeliverySecretForm::ModuleLweCat5,
        ])),
        minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
        ..Default::default()
    })
}
