//! Shared test helpers, secret-free `tracing` capture subscriber, and constructor / accessor / `Debug` tests for [`super`] (`CR-03`).

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::call::{
    EntropyCallDeps, EntropyCallDepsOverrides, EntropyCallParams, EntropyMemberMap,
    build_entropy_call_deps,
};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, EntropyOutputOverrides,
    build_entropy_declaration, build_entropy_output,
};
use entropy_port::port::{EntropyCallFuture, EntropyPortParams, EntropyPortPayload, IEntropyPort};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

use crate::declaration::{
    ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES, ML_DSA_87_INNER_ENTROPY_IDENTIFIER,
};
use crate::error::{MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, build_ml_dsa_87_error};
use crate::settings::{
    ML_DSA_87_MEMBER_IDENTIFIER, MlDsa87SettingsParamsOverrides, build_ml_dsa_87_settings,
};

use super::telemetry::{
    SignTelemetryContext, VerifyTelemetryContext, build_sign_span, build_verify_span,
    emit_sign_err_event, emit_sign_ok_event, emit_verify_err_event, emit_verify_ok_event,
};
use super::{
    ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL, ML_DSA_87_SIGN_SPAN_NAME, ML_DSA_87_VERIFY_SPAN_NAME,
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParamsOverrides,
    MlDsa87SignatureConcreteDepsOverrides, build_ml_dsa_87_signature_concrete,
    build_ml_dsa_87_signature_concrete_constructor_params, build_ml_dsa_87_signature_concrete_deps,
};

pub(super) fn poll_immediate<F: Future>(future: Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match future.poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-process concrete future resolved to Poll::Pending"),
    }
}

#[derive(Clone, Debug)]
pub(super) struct CapturedTraceRecord {
    pub(super) kind: &'static str,
    pub(super) name: String,
    pub(super) level: Level,
    pub(super) fields: Vec<(String, String)>,
}

#[derive(Default)]
struct FieldCollector {
    fields: Vec<(String, String)>,
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields
            .push((field.name().to_owned(), format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .push((field.name().to_owned(), value.to_owned()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }
}

#[derive(Clone)]
pub(super) struct CapturingSubscriber {
    records: Arc<Mutex<Vec<CapturedTraceRecord>>>,
    next_id: Arc<AtomicU64>,
}

impl Default for CapturingSubscriber {
    fn default() -> Self {
        Self {
            records: Arc::new(Mutex::new(Vec::new())),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }
}

impl CapturingSubscriber {
    pub(super) fn capture<T>(&self, operation: impl FnOnce() -> T) -> T {
        ensure_global_capture_dispatch();
        let _guard = ThreadCaptureGuard::enter(self.clone());
        operation()
    }

    pub(super) fn snapshot(&self) -> Vec<CapturedTraceRecord> {
        self.records.lock().expect("trace records lock").clone()
    }

    fn record_new_span(&self, span: &Attributes<'_>) -> Id {
        let mut collector = FieldCollector::default();
        span.record(&mut collector);
        self.records
            .lock()
            .expect("trace records lock")
            .push(CapturedTraceRecord {
                kind: "span",
                name: span.metadata().name().to_owned(),
                level: *span.metadata().level(),
                fields: collector.fields,
            });
        let raw_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(raw_id)
    }

    fn record_event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector::default();
        event.record(&mut collector);
        self.records
            .lock()
            .expect("trace records lock")
            .push(CapturedTraceRecord {
                kind: "event",
                name: event.metadata().name().to_owned(),
                level: *event.metadata().level(),
                fields: collector.fields,
            });
    }
}

thread_local! {
    static ACTIVE_CAPTURING_SUBSCRIBER: RefCell<Option<CapturingSubscriber>> =
        const { RefCell::new(None) };
}

static GLOBAL_CAPTURE_DISPATCH: OnceLock<Dispatch> = OnceLock::new();

struct ThreadCaptureGuard {
    previous: Option<CapturingSubscriber>,
}

impl ThreadCaptureGuard {
    fn enter(subscriber: CapturingSubscriber) -> Self {
        let previous =
            ACTIVE_CAPTURING_SUBSCRIBER.with(|slot| slot.borrow_mut().replace(subscriber));
        Self { previous }
    }
}

impl Drop for ThreadCaptureGuard {
    fn drop(&mut self) {
        let restored = self.previous.take();
        ACTIVE_CAPTURING_SUBSCRIBER.with(|slot| {
            *slot.borrow_mut() = restored;
        });
    }
}

struct ThreadScopedCapturingDispatch;

impl ThreadScopedCapturingDispatch {
    fn current_thread_subscriber() -> Option<CapturingSubscriber> {
        ACTIVE_CAPTURING_SUBSCRIBER.with(|slot| slot.borrow().clone())
    }
}

impl Subscriber for ThreadScopedCapturingDispatch {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        ACTIVE_CAPTURING_SUBSCRIBER.with(|slot| slot.borrow().is_some())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        Self::current_thread_subscriber()
            .map_or_else(|| Id::from_u64(u64::MAX), |sub| sub.record_new_span(span))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if let Some(sub) = Self::current_thread_subscriber() {
            sub.record_event(event);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn ensure_global_capture_dispatch() {
    let _ = GLOBAL_CAPTURE_DISPATCH.get_or_init(|| {
        let dispatch = Dispatch::new(ThreadScopedCapturingDispatch);
        tracing::dispatcher::set_global_default(dispatch.clone())
            .expect("concrete test binary installs a single global thread-scoped tracing dispatch");

        let warmup_key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
        let sign_ctx = SignTelemetryContext {
            member_identifier: ML_DSA_87_MEMBER_IDENTIFIER,
            layer_role: SignatureLayerRole::HandshakeAndContent,
            signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        };
        let verify_ctx = VerifyTelemetryContext {
            member_identifier: ML_DSA_87_MEMBER_IDENTIFIER,
            layer_role: SignatureLayerRole::HandshakeAndContent,
            verifying_key_form: VerifyingKeyFormDescriptor::MlDsa87,
            message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            signature_form: DigitalSignatureFormDescriptor::MlDsa87,
        };
        let sign_err = build_signature_error(SignatureErrorConstructorParamsOverrides::default());
        let verify_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
            operation: Some(SignatureOperationKind::Verify),
            ..SignatureErrorConstructorParamsOverrides::default()
        });

        let mut warmed_up = false;
        for attempt in 0_u16..512_u16 {
            let probe = CapturingSubscriber::default();
            {
                let _guard = ThreadCaptureGuard::enter(probe.clone());
                tracing::callsite::rebuild_interest_cache();
                let _sign_span = build_sign_span(
                    &warmup_key,
                    ML_DSA_87_MEMBER_IDENTIFIER,
                    SignatureLayerRole::HandshakeAndContent,
                );
                let _verify_span = build_verify_span(
                    &warmup_key,
                    ML_DSA_87_MEMBER_IDENTIFIER,
                    SignatureLayerRole::HandshakeAndContent,
                );
                emit_sign_ok_event(&sign_ctx, DigitalSignatureFormDescriptor::MlDsa87, 0_u64);
                emit_sign_err_event(&sign_ctx, &sign_err, 0_u64);
                emit_verify_ok_event(
                    &verify_ctx,
                    SignatureVerificationFormDescriptor::MlDsa87,
                    0_u64,
                );
                emit_verify_err_event(&verify_ctx, &verify_err, 0_u64);
            }
            let records = probe.snapshot();
            let has_sign_span = records
                .iter()
                .any(|r| r.kind == "span" && r.name == ML_DSA_87_SIGN_SPAN_NAME);
            let has_verify_span = records
                .iter()
                .any(|r| r.kind == "span" && r.name == ML_DSA_87_VERIFY_SPAN_NAME);
            let info_count = records
                .iter()
                .filter(|r| r.kind == "event" && r.level == Level::INFO)
                .count();
            let warn_count = records
                .iter()
                .filter(|r| r.kind == "event" && r.level == Level::WARN)
                .count();
            if has_sign_span && has_verify_span && info_count == 2 && warn_count == 2 {
                warmed_up = true;
                break;
            }
            if attempt < 64_u16 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        tracing::callsite::rebuild_interest_cache();
        assert!(
            warmed_up,
            "concrete_signature_ml_dsa_87 telemetry callsites must complete registration warmup"
        );
        dispatch
    });
}

struct OpaqueNonDebugEntropyPort {
    private_marker: &'static str,
}

impl IEntropyPort for OpaqueNonDebugEntropyPort {
    fn invoke<'a>(
        &'a self,
        _params: EntropyPortParams,
        _payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        let _ = self.private_marker;
        Box::pin(std::future::ready(Ok(build_entropy_output(
            EntropyOutputOverrides::default(),
        ))))
    }
}

pub(super) fn call_entropy_noop<'a>(
    deps: &'a EntropyCallDeps,
    params: EntropyCallParams,
    payload: EntropyPortPayload,
) -> EntropyCallFuture<'a> {
    entropy_port::call::call_entropy(deps, params, payload)
}

/// Covers: CR-03, BRANCH-CONCRETE-TRY-NEW-ENTROPY-ACCEPTANCE-REFUSED
/// Contract: try_new refuses an inner EntropyDeclaration whose draw_bounds exclude 32 bytes ahead of construction and preserves EntropyCompositionRefusal unchanged inside MlDsa87ErrorReason::EntropyAcceptance.
/// Arrange: built MlDsa87SignatureConcreteConstructorParams overriding inner_entropy_declaration to an Os EntropyDeclaration bounded strictly to 1..=16 bytes excluding 32 bytes.
/// Act: evaluate MlDsa87SignatureConcrete::try_new.
/// Assert: returns the whole expected Err(MlDsa87Error) wrapping EntropyAcceptance(PlanDrawByteLengthOutsideDeclaredBounds { identifier: Os, plan_draw_byte_length: 32, .. }) and entropy_composition_refusal() recovers Some(&refusal).
#[test]
fn try_new_refuses_inner_entropy_declaration_excluding_32_bytes() {
    // Arrange
    let narrow_decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(16),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let expected_refusal = EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds {
        identifier: ML_DSA_87_INNER_ENTROPY_IDENTIFIER,
        plan_draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
        declared_bounds: narrow_decl.draw_bounds(),
    };
    let expected_err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::EntropyAcceptance(expected_refusal)),
    });
    let params = build_ml_dsa_87_signature_concrete_constructor_params(
        MlDsa87SignatureConcreteConstructorParamsOverrides {
            inner_entropy_declaration: Some(narrow_decl),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        },
    );

    // Act
    let outcome = MlDsa87SignatureConcrete::try_new(params);

    // Assert
    let err = outcome.expect_err("inner entropy declaration excluding 32B must be refused");
    assert_eq!(err, expected_err);
    assert_eq!(err.entropy_composition_refusal(), Some(&expected_refusal));
} // try_new_refuses_inner_entropy_declaration_excluding_32_bytes

/// Covers: CR-03, BRANCH-CONCRETE-TRY-NEW-VALID
/// Contract: try_new admits an enclosing 1..=4,096 Os EntropyDeclaration, narrows scoped_entropy_declaration strictly to 32..=32 bytes, and exposes the 51-byte child-key label and canonical tracing span constants.
/// Arrange: built MlDsa87SignatureConcreteConstructorParams overriding inner_entropy_declaration to the full 1..=4,096 Os EntropyDeclaration.
/// Act: evaluate MlDsa87SignatureConcrete::try_new and inspect scoped_entropy_declaration(), member_identifier(), ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL, ML_DSA_87_SIGN_SPAN_NAME, and ML_DSA_87_VERIFY_SPAN_NAME.
/// Assert: returns Ok with scoped_entropy_declaration().draw_bounds() equal to 32..=32, member_identifier() == SignatureIdentifier::MlDsa87, ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL.len() == 51, and canonical sign and verify span names.
#[test]
fn try_new_admits_enclosing_entropy_declaration_and_narrows_to_32_bytes() {
    // Arrange
    let wide_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let params = build_ml_dsa_87_signature_concrete_constructor_params(
        MlDsa87SignatureConcreteConstructorParamsOverrides {
            inner_entropy_declaration: Some(wide_decl),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        },
    );

    // Act
    let concrete =
        MlDsa87SignatureConcrete::try_new(params).expect("wide Os declaration admits 32B");

    // Assert
    assert_eq!(concrete.member_identifier(), ML_DSA_87_MEMBER_IDENTIFIER);
    assert_eq!(
        concrete
            .scoped_entropy_declaration()
            .draw_bounds()
            .min_draw_byte_length(),
        32
    );
    assert_eq!(
        concrete
            .scoped_entropy_declaration()
            .draw_bounds()
            .max_draw_byte_length(),
        32
    );
    assert_eq!(ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL.len(), 51);
    assert_eq!(
        ML_DSA_87_SIGN_SPAN_NAME,
        "concrete_signature_ml_dsa_87.sign"
    );
    assert_eq!(
        ML_DSA_87_VERIFY_SPAN_NAME,
        "concrete_signature_ml_dsa_87.verify"
    );
} // try_new_admits_enclosing_entropy_declaration_and_narrows_to_32_bytes

/// Covers: CR-03, BRANCH-CONCRETE-ACCESSORS-AND-SECRET-FREE-DEBUG
/// Contract: metadata accessors project sealed declaration, family_declaration, settings, scoped_entropy_declaration, and member_identifier, while Debug on deps and concrete renders sorted registered EntropyIdentifier keys without requiring Debug on dyn IEntropyPort or leaking secrets or vendor names.
/// Arrange: an OpaqueNonDebugEntropyPort carrying a private marker registered under EntropyIdentifier::Os inside MlDsa87SignatureConcreteDeps and sealed into MlDsa87SignatureConcrete, alongside a default build_ml_dsa_87_signature_concrete instance.
/// Act: evaluate all five accessors and format both MlDsa87SignatureConcreteDeps and MlDsa87SignatureConcrete via std::fmt::Debug.
/// Assert: all five accessors and default_built return sealed MlDsa87 metadata and emitted forms with 32..=32 entropy bounds and zero address derivation or key recovery, and Debug text includes MlDsa87SignatureConcreteDeps, MlDsa87SignatureConcrete, Os, and MlDsa87 while omitting private_marker and "fips204".
#[test]
fn accessors_and_debug_render_sealed_metadata_without_leaking_secrets_or_vendor_types() {
    // Arrange
    let mut members = EntropyMemberMap::new();
    members.insert(
        EntropyIdentifier::Os,
        Arc::new(OpaqueNonDebugEntropyPort {
            private_marker: "OPAQUE_INTERNAL_SECRET_NEVER_LOGGED",
        }),
    );
    let deps = build_ml_dsa_87_signature_concrete_deps(MlDsa87SignatureConcreteDepsOverrides {
        entropy_deps: Some(build_entropy_call_deps(
            members,
            EntropyCallDepsOverrides::default(),
        )),
        call_entropy: Some(call_entropy_noop),
    });
    let concrete =
        MlDsa87SignatureConcrete::try_new(build_ml_dsa_87_signature_concrete_constructor_params(
            MlDsa87SignatureConcreteConstructorParamsOverrides {
                deps: Some(deps.clone()),
                settings: None,
                inner_entropy_declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                        max_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                        ..EntropyDeclarationConstructorParamsOverrides::default()
                    },
                )),
            },
        ))
        .expect("valid concrete");
    let default_built = build_ml_dsa_87_signature_concrete(
        MlDsa87SignatureConcreteConstructorParamsOverrides::default(),
    );

    // Act
    let deps_debug = format!("{deps:?}");
    let concrete_debug = format!("{concrete:?}");
    let decl = concrete.declaration();
    let fam = concrete.family_declaration();
    let settings = concrete.settings();
    let scoped = concrete.scoped_entropy_declaration();
    let member_id = concrete.member_identifier();

    // Assert
    assert_eq!(member_id, ML_DSA_87_MEMBER_IDENTIFIER);
    assert_eq!(
        settings,
        build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides)
    );
    assert_eq!(decl.family_declaration(), fam);
    assert!(!fam.exposes_address_derivation());
    assert!(!fam.exposes_public_key_recovery());
    assert_eq!(
        fam.emitted_signature_form(),
        DigitalSignatureFormDescriptor::MlDsa87
    );
    assert_eq!(
        fam.emitted_verification_form(),
        SignatureVerificationFormDescriptor::MlDsa87
    );
    assert_eq!(
        decl.emitted_verifying_key_form(),
        VerifyingKeyFormDescriptor::MlDsa87
    );
    assert_eq!(scoped.draw_bounds().min_draw_byte_length(), 32);
    assert_eq!(scoped.draw_bounds().max_draw_byte_length(), 32);
    assert_eq!(
        default_built.member_identifier(),
        ML_DSA_87_MEMBER_IDENTIFIER
    );
    assert!(deps_debug.contains("MlDsa87SignatureConcreteDeps"));
    assert!(deps_debug.contains("Os"));
    assert!(!deps_debug.contains("OPAQUE_INTERNAL_SECRET_NEVER_LOGGED"));
    assert!(concrete_debug.contains("MlDsa87SignatureConcrete"));
    assert!(concrete_debug.contains("MlDsa87"));
    assert!(concrete_debug.contains("Os"));
    assert!(!concrete_debug.contains("OPAQUE_INTERNAL_SECRET_NEVER_LOGGED"));
    assert!(!concrete_debug.contains("fips204"));
} // accessors_and_debug_render_sealed_metadata_without_leaking_secrets_or_vendor_types
