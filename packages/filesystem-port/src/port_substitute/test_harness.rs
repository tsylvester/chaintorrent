//! Shared polling, thread-isolated `tracing` capture, and whole-error assertion helpers for [`super`] unit tests.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::error::{
    FilesystemError, FilesystemErrorNewParams, FilesystemPostCustodyDisposition,
    FilesystemPreCustodyDisposition, FilesystemRecoveredInputs, FilesystemStageErrorContext,
    FilesystemTypedFailure,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("in-memory substitute future must resolve immediately"),
    }
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Vec<CapturedSpan>,
    pub(super) events: Vec<BTreeMap<String, String>>,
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

struct IdleSubscriber;

impl Subscriber for IdleSubscriber {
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

struct ThreadCaptureSubscriber {
    next_id: AtomicU64,
    captured: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for ThreadCaptureSubscriber {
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
        let mut visitor = FieldMapVisitor::default();
        span.record(&mut visitor);
        let mut guard = self
            .captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.spans.push(CapturedSpan {
            name: span.metadata().name().to_owned(),
            fields: visitor.fields,
        });
        let raw = self
            .next_id
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        Id::from_u64(raw)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        let mut guard = self
            .captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.events.push(visitor.fields);
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

static GLOBAL_TRACING_INIT: OnceLock<()> = OnceLock::new();

pub(super) fn capture_telemetry<F, R>(f: F) -> (R, CapturedTelemetry)
where
    F: FnOnce() -> R,
{
    GLOBAL_TRACING_INIT.get_or_init(|| {
        let _ = tracing::dispatcher::set_global_default(Dispatch::new(IdleSubscriber));
    });
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = ThreadCaptureSubscriber {
        next_id: AtomicU64::new(0),
        captured: Arc::clone(&captured),
    };
    let result = tracing::dispatcher::with_default(&Dispatch::new(subscriber), f);
    let snapshot = captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    (result, snapshot)
}

pub(super) fn assert_pre_custody_member_error<M>(
    actual_err: FilesystemError,
    expected_stage_context: FilesystemStageErrorContext,
    expected_disposition: FilesystemPreCustodyDisposition,
    expected_member: M,
    expected_recovered_outer: Option<FilesystemRecoveredInputs>,
    expected_recovered_extract: Option<FilesystemRecoveredInputs>,
) where
    M: Error + Clone + Debug + PartialEq + Send + Sync + 'static,
{
    let expected_outer = FilesystemError::new(FilesystemErrorNewParams {
        stage_context: expected_stage_context,
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition: expected_disposition,
            source: Box::new(expected_member.clone()),
            optional_recovered_inputs: expected_recovered_outer,
        },
    });
    assert_eq!(&actual_err, &expected_outer);
    assert_eq!(
        actual_err.downcast_member_source_ref::<M>(),
        Some(&expected_member)
    );
    assert_eq!(
        actual_err.into_recovered_inputs(),
        expected_recovered_extract
    );
}

pub(super) fn assert_post_custody_member_error<M>(
    actual_err: FilesystemError,
    expected_stage_context: FilesystemStageErrorContext,
    expected_disposition: FilesystemPostCustodyDisposition,
    expected_member: M,
) where
    M: Error + Clone + Debug + PartialEq + Send + Sync + 'static,
{
    let expected_outer = FilesystemError::new(FilesystemErrorNewParams {
        stage_context: expected_stage_context,
        failure: FilesystemTypedFailure::PostCustodyMember {
            disposition: expected_disposition,
            source: Box::new(expected_member.clone()),
        },
    });
    assert_eq!(&actual_err, &expected_outer);
    assert_eq!(
        actual_err.downcast_member_source_ref::<M>(),
        Some(&expected_member)
    );
    assert_eq!(actual_err.into_recovered_inputs(), None);
}
