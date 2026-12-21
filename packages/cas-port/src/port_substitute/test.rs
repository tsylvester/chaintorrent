//! Unit-test module hub, thread-safe `tracing` capture harness, and shared fixture helpers for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, build_deployment_id};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::call::{CasVerifiedTarballFixture, build_cas_verified_tarball_fixture_corpus};
use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasOperationKind, CasProjectPinId, CasProjectPinIdConstructorParams,
    CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
use crate::port::{
    CasCallPayload, CasCallReturn, CasCommitArtifactInput, CasCommitProvenanceInput, CasInput,
    CasInvocationEnvelope, CasOperationInput, CasPortParams, CasProjectPinSlot, ICasPort,
};

pub(super) const TEST_BASE_TS: u64 = 1_700_000_000_000;

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEvent {
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Vec<CapturedSpan>,
    pub(super) events: Vec<CapturedEvent>,
}

pub(super) struct TelemetryCapture<T> {
    pub(super) value: T,
    pub(super) telemetry: CapturedTelemetry,
}

#[derive(Default)]
struct FieldMapVisitor {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldMapVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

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

struct RecordingSubscriber {
    next_id: AtomicU64,
    telemetry: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let mut visitor = FieldMapVisitor::default();
        attrs.record(&mut visitor);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.spans.push(CapturedSpan {
            name: attrs.metadata().name().to_owned(),
            fields: visitor.fields,
        });
        let raw = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        Id::from_u64(raw)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.events.push(CapturedEvent {
            fields: visitor.fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn ensure_global_idle_subscriber() {
    static GLOBAL_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = GLOBAL_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
    });
}

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("substitute future must resolve immediately"),
    }
}

pub(super) fn invoke_with_telemetry(
    port: &dyn ICasPort,
    params: CasPortParams,
    payload: CasCallPayload,
) -> TelemetryCapture<CasCallReturn> {
    ensure_global_idle_subscriber();
    let telemetry = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = RecordingSubscriber {
        next_id: AtomicU64::new(1),
        telemetry: Arc::clone(&telemetry),
    };
    let value = tracing::subscriber::with_default(subscriber, || {
        poll_ready(port.invoke(params, payload)).map_err(Box::new)
    })
    .map_err(|boxed| *boxed);
    let captured = telemetry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    TelemetryCapture {
        value,
        telemetry: captured,
    }
}

pub(super) fn make_stage_key(scope: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: scope,
        correlation_id: [tag.max(1); CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1).max(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: TEST_BASE_TS,
    })
    .expect("valid test stage key")
}

pub(super) fn make_public_ticket(marker: &[u8]) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: marker.len(),
        },
        material: SingleUseMaterial::Public(marker.to_vec()),
    })
    .expect("valid public ticket")
}

pub(super) fn make_pin_id(fill: u8) -> CasProjectPinId {
    CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
        bytes: [fill.max(1); BYTES64_IDENTIFIER_BYTES],
    })
    .expect("valid pin id")
}

pub(super) fn make_plan(
    operation: CasOperationKind,
    finality: Option<CasFinalityMode>,
    quota_form: CasQuotaFormDescriptor,
    eviction_form: CasEvictionFormDescriptor,
) -> CasStagePlanParams {
    let (finalizer_wired, compensation_wired) = match finality {
        Some(CasFinalityMode::Compensable) => (true, true),
        Some(CasFinalityMode::Resumable | CasFinalityMode::Terminal) | None => (false, false),
    };
    let declared_tarball_byte_ceiling = match quota_form {
        CasQuotaFormDescriptor::UnboundedRetention => None,
        CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
            Some(max_retained_bytes.get())
        }
    };
    CasStagePlanParams {
        operation,
        requested_finality: finality,
        finalizer_wired,
        compensation_wired,
        admit_crash_repetition: false,
        quota_form,
        eviction_form,
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        declared_tarball_byte_ceiling,
    }
}

pub(super) fn make_commit_input(
    fixture: &CasVerifiedTarballFixture,
    reauthorizable: Option<bool>,
    pin_slot: CasProjectPinSlot,
) -> CasOperationInput {
    let commit_provenance = match reauthorizable {
        None => CasCommitProvenanceInput::PublicUpstreamIngest,
        Some(reauthorizable_after_eviction) => {
            CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                deployment_id: build_deployment_id(Default::default()),
                reauthorizable_after_eviction,
            }
        }
    };
    CasOperationInput::CommitArtifact(CasCommitArtifactInput {
        target_root: fixture.target_root.clone(),
        tarball_outboard: fixture.tarball_outboard.clone(),
        tarball_slices: fixture.tarball_slices.clone(),
        commit_provenance,
        pin_slot,
    })
}

pub(super) fn make_fresh_payload(
    scope: IdempotencyScopeKind,
    tag: u8,
    operation_input: CasOperationInput,
    ticket: Option<SingleUseWrapper>,
) -> CasCallPayload {
    CasCallPayload {
        idempotency_key: make_stage_key(scope, tag),
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input,
            single_use_ticket: ticket,
        })),
    }
}

pub(super) fn corpus_fixtures() -> Vec<CasVerifiedTarballFixture> {
    build_cas_verified_tarball_fixture_corpus()
}
