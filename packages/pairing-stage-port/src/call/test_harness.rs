//! Private `#[cfg(test)]` bounded future poller, capturing `tracing::Subscriber`, and narrowed declaration helper for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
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

/// Captured span or event record from the private in-memory `tracing::Subscriber`.
#[derive(Clone, Debug)]
pub(super) struct CapturedTraceRecord {
    pub(super) target_name: String,
    pub(super) fields: BTreeMap<String, String>,
}

/// Lightweight in-memory `tracing::Subscriber` recording span attributes and structured event fields for secret-free observability proofs.
#[derive(Clone, Default)]
pub(super) struct CapturingTracingSubscriber {
    pub(super) spans: Arc<Mutex<Vec<CapturedTraceRecord>>>,
    pub(super) events: Arc<Mutex<Vec<CapturedTraceRecord>>>,
}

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

impl tracing::Subscriber for CapturingTracingSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut collector = FieldCollector(BTreeMap::new());
        span.record(&mut collector);
        if let Ok(mut guard) = self.spans.lock() {
            guard.push(CapturedTraceRecord {
                target_name: span.metadata().name().to_owned(),
                fields: collector.0,
            });
        }
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut collector = FieldCollector(BTreeMap::new());
        event.record(&mut collector);
        if let Ok(mut guard) = self.events.lock() {
            guard.push(CapturedTraceRecord {
                target_name: event.metadata().name().to_owned(),
                fields: collector.0,
            });
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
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
