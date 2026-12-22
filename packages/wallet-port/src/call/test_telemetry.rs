//! Unit tests capturing direct `tracing` spans and structured outcome events for [`super::call_wallet`] via a bounded, scoped per-thread subscriber.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::SignatureSchemeId;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    WalletExecutionContext, WalletExecutionContextConstructorParams, WalletIdentifier, WalletInput,
    WalletOperationKind, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletSigningRequestFormDescriptor, WalletStagePlanParams,
    WalletStagePlanParamsConstructorParams, build_wallet_session_binding,
};
use crate::port::WalletInvocationEnvelope;

use super::call_wallet;
use super::interface::{WalletCallDeps, WalletCallParams, WalletCallPayload};
use super::test_fixtures::{
    canonical_eip1193_declaration, signing_request_for_base, single_member_deps,
};
use super::test_harness::{TestPortBehavior, make_presence_ticket, poll_ready};

const MAX_CAPTURED_RECORDS: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RecordedFields {
    str_fields: BTreeMap<String, String>,
    u64_fields: BTreeMap<String, u64>,
    bool_fields: BTreeMap<String, bool>,
    debug_fields: BTreeMap<String, String>,
}

impl RecordedFields {
    fn str_field(&self, key: &str) -> Option<&str> {
        self.str_fields.get(key).map(String::as_str)
    }

    fn contains_substring(&self, needle: &str) -> bool {
        self.str_fields.values().any(|v| v.contains(needle))
            || self.debug_fields.values().any(|v| v.contains(needle))
    }
}

fn assert_call_span_identity(
    span: &CapturedSpan,
    expected_corr: &str,
    expected_stage: &str,
    expected_member: &str,
) {
    assert_eq!(span.name, "wallet_port.call_wallet");
    assert_eq!(span.fields.str_field("correlation_id"), Some(expected_corr));
    assert_eq!(
        span.fields.str_field("stage_identity_digest"),
        Some(expected_stage)
    );
    assert_eq!(span.fields.str_field("member_id"), Some(expected_member));
    assert!(span.fields.debug_fields.is_empty());
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CapturedSpan {
    name: String,
    fields: RecordedFields,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CapturedEvent {
    level: Level,
    fields: RecordedFields,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CapturedTelemetry {
    spans: Vec<CapturedSpan>,
    events: Vec<CapturedEvent>,
}

struct FieldRecorder {
    fields: RecordedFields,
}

impl Visit for FieldRecorder {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .u64_fields
            .insert(field.name().to_owned(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .bool_fields
            .insert(field.name().to_owned(), value);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let formatted = format!("{value:?}");
        if field.name() == "message" {
            self.fields
                .str_fields
                .insert(field.name().to_owned(), formatted);
        } else {
            self.fields
                .debug_fields
                .insert(field.name().to_owned(), formatted);
        }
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
        let mut recorder = FieldRecorder {
            fields: RecordedFields::default(),
        };
        attrs.record(&mut recorder);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.spans.len() < MAX_CAPTURED_RECORDS {
            guard.spans.push(CapturedSpan {
                name: attrs.metadata().name().to_owned(),
                fields: recorder.fields,
            });
        }
        let raw = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        Id::from_u64(raw)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut recorder = FieldRecorder {
            fields: RecordedFields::default(),
        };
        event.record(&mut recorder);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.events.len() < MAX_CAPTURED_RECORDS {
            guard.events.push(CapturedEvent {
                level: *event.metadata().level(),
                fields: recorder.fields,
            });
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn capture_telemetry<T>(operation: impl FnOnce() -> T) -> (T, CapturedTelemetry) {
    static GLOBAL_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = GLOBAL_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
    });
    let telemetry = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = RecordingSubscriber {
        next_id: AtomicU64::new(1),
        telemetry: Arc::clone(&telemetry),
    };
    let value = tracing::subscriber::with_default(subscriber, operation);
    let snapshot = telemetry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    (value, snapshot)
}

fn telemetry_execution_context() -> WalletExecutionContext {
    WalletExecutionContext::try_new(WalletExecutionContextConstructorParams {
        idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id: [0xA1_u8; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [0xB2_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_123,
        })
        .expect("valid stage key"),
        input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest {
                bytes: [0xC3_u8; KEYED_DIGEST_BYTE_LENGTH],
            },
        })
        .expect("valid fingerprint"),
    })
    .expect("valid execution context")
}

fn sign_plan_for_decl(
    declaration: &crate::declaration::WalletMemberDeclaration,
) -> WalletStagePlanParams {
    WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation: WalletOperationKind::SignExplicitNonceIntent,
        target_chain_id: declaration
            .access_scope()
            .allowed_chains()
            .iter()
            .next()
            .expect("chain")
            .clone(),
        expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
        expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        expected_signing_request_form: Some(WalletSigningRequestFormDescriptor::BaseEip712),
        expected_signer_account: declaration
            .access_scope()
            .allowed_accounts()
            .iter()
            .next()
            .expect("account")
            .clone(),
        allowed_target_contracts: declaration.access_scope().allowed_contracts().clone(),
        allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
        allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
        pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
        presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        session_auth_policy: declaration.session_auth_policy(),
        call_bounds: declaration.call_bounds(),
    })
    .expect("valid sign plan")
}

/// Covers: IW-07@v2, BS32@v2, BRANCH-CALL-SUCCESS
/// Contract: call_wallet runs inside a `wallet_port.call_wallet` tracing span carrying run-key correlation_id, stage_identity_digest, execution_scope, issued_at_unix_millis, operation, and member_id, and emits a secret-free INFO success event carrying monotonic duration_micros without leaking VerificationSecret or presence-ticket bytes.
/// Arrange: conformant Eip1193 member with MemoryOnlyVerificationToken, sentinel auth secret "WALLET_SECRET_16", and sentinel presence ticket "WALLET_TICKET_16".
/// Act: invoke call_wallet inside a scoped per-thread tracing subscriber capture.
/// Assert: call succeeds; exactly one span and one INFO event are captured carrying exact correlation_id, stage_identity_digest, member_id, and u64 duration_micros; zero debug_fields and zero sentinel secret or ticket substrings appear in any field.
#[test]
fn call_wallet_telemetry_emits_secret_free_span_and_success_event_with_duration_micros() {
    // Arrange
    let decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::MemoryOnlyVerificationToken);
    let deps = single_member_deps(decl.clone(), TestPortBehavior::Conformant);
    let plan = sign_plan_for_decl(&decl);
    let auth_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
        secret_bytes: b"WALLET_SECRET_16".to_vec(),
    })
    .expect("verification secret builds");
    let payload = WalletCallPayload {
        execution_context: telemetry_execution_context(),
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            session_binding: build_wallet_session_binding(Default::default()),
            signing_request: Some(signing_request_for_base(77)),
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: Some(make_presence_ticket(b"WALLET_TICKET_16")),
            session_auth_token: Some(auth_secret),
        }),
    };
    let expected_corr = "a1".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage = "b2".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);

    // Act
    let (result, captured) = capture_telemetry(|| {
        poll_ready(call_wallet(
            &deps,
            WalletCallParams {
                identifier: WalletIdentifier::Eip1193,
                plan_params: plan,
            },
            payload,
        ))
    });

    // Assert
    assert!(result.is_ok());
    let call_spans: Vec<&CapturedSpan> = captured
        .spans
        .iter()
        .filter(|s| s.name == "wallet_port.call_wallet")
        .collect();
    let call_events: Vec<&CapturedEvent> = captured
        .events
        .iter()
        .filter(|e| {
            e.fields.str_fields.get("message").map(String::as_str) == Some("wallet_call_succeeded")
        })
        .collect();
    assert_eq!(call_spans.len(), 1);
    assert_eq!(call_events.len(), 1);

    let span = call_spans[0];
    assert_call_span_identity(span, &expected_corr, &expected_stage, "eip1193");
    assert_eq!(
        span.fields.str_field("execution_scope"),
        Some("stage_execution")
    );
    assert_eq!(
        span.fields.u64_fields.get("issued_at_unix_millis"),
        Some(&1_700_000_000_123_u64)
    );
    assert_eq!(
        span.fields.str_field("operation"),
        Some("sign_explicit_nonce_intent")
    );

    let event = call_events[0];
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.fields.str_field("outcome"), Some("succeeded"));
    assert!(event.fields.u64_fields.contains_key("duration_micros"));
    assert_eq!(event.fields.str_field("member_id"), Some("eip1193"));
    assert_eq!(
        event.fields.str_field("operation"),
        Some("sign_explicit_nonce_intent")
    );
    assert_eq!(
        event.fields.str_field("verified_session_form"),
        Some("wallet_session_eip1193_base_eip712")
    );
    assert_eq!(
        event.fields.str_field("emitted_signed_intent_form"),
        Some("signed_intent_evm_eip712")
    );
    assert_eq!(
        event.fields.bool_fields.get("presence_committed"),
        Some(&true)
    );
    assert!(event.fields.debug_fields.is_empty());

    for sentinel in ["WALLET_SECRET_16", "WALLET_TICKET_16"] {
        assert!(
            captured
                .spans
                .iter()
                .all(|s| !s.fields.contains_substring(sentinel))
        );
        assert!(
            captured
                .events
                .iter()
                .all(|e| !e.fields.contains_substring(sentinel))
        );
    }
} // call_wallet_telemetry_emits_secret_free_span_and_success_event_with_duration_micros

/// Covers: IW-07@v2, BS32@v2, BRANCH-UNSELECTED-MEMBER, BRANCH-PRE-DISPATCH-SECRET-ISOLATION-REFUSED, BRANCH-PORT-INVOKE-ERROR-PROPAGATED
/// Contract: call_wallet error paths emit WARN events inside `wallet_port.call_wallet` carrying u64 duration_micros, disposition, failed_capability, recovery_action, member_id, and secret-free canonical refusal_detail (or "opaque_member_source" when refusal_detail is None) without leaking secret or opaque-error payloads.
/// Arrange: empty WalletCallDeps (unselected member), conformant member fed a forbidden IdentitySigningKey carrying "FORBIDDEN_KEY_16", and port returning opaque SampleWalletMemberError { diagnostic_code: 9001 }, each carrying a presence ticket.
/// Act: invoke call_wallet across all three error paths inside scoped per-thread tracing captures and extract unconsumed_presence_ticket.
/// Assert: every capture records correlation_id, stage_identity_digest, member_id, u64 duration_micros, exact disposition, exact canonical refusal_detail (or "opaque_member_source"), zero debug_fields, zero secret leak, and intact ticket recovery.
#[test]
fn call_wallet_telemetry_emits_duration_micros_disposition_and_refusal_detail_on_errors() {
    // Arrange
    let decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let plan = sign_plan_for_decl(&decl);
    let empty_deps = WalletCallDeps {
        members: BTreeMap::new(),
    };
    let conformant_deps = single_member_deps(decl.clone(), TestPortBehavior::Conformant);
    let opaque_deps = single_member_deps(
        decl,
        TestPortBehavior::PropagateOpaqueMemberError {
            diagnostic_code: 9_001,
        },
    );
    let forbidden_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 16,
        },
        secret_bytes: b"FORBIDDEN_KEY_16".to_vec(),
    })
    .expect("forbidden secret builds");
    let expected_corr = "a1".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage = "b2".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);

    // Act
    let (unselected_res, unselected_tel) = capture_telemetry(|| {
        poll_ready(call_wallet(
            &empty_deps,
            WalletCallParams {
                identifier: WalletIdentifier::Eip1193,
                plan_params: plan.clone(),
            },
            WalletCallPayload {
                execution_context: telemetry_execution_context(),
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    session_binding: build_wallet_session_binding(Default::default()),
                    signing_request: Some(signing_request_for_base(81)),
                    signer_key_commitment: None,
                    pq_rotation_anchor: None,
                    presence_ticket: Some(make_presence_ticket(b"UNSEL_TKT_SECRET")),
                    session_auth_token: None,
                }),
            },
        ))
    });
    let (iso_res, iso_tel) = capture_telemetry(|| {
        poll_ready(call_wallet(
            &conformant_deps,
            WalletCallParams {
                identifier: WalletIdentifier::Eip1193,
                plan_params: plan.clone(),
            },
            WalletCallPayload {
                execution_context: telemetry_execution_context(),
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    session_binding: build_wallet_session_binding(Default::default()),
                    signing_request: Some(signing_request_for_base(82)),
                    signer_key_commitment: None,
                    pq_rotation_anchor: None,
                    presence_ticket: Some(make_presence_ticket(b"ISO_TKT_SECRET16")),
                    session_auth_token: Some(forbidden_secret),
                }),
            },
        ))
    });
    let (opaque_res, opaque_tel) = capture_telemetry(|| {
        poll_ready(call_wallet(
            &opaque_deps,
            WalletCallParams {
                identifier: WalletIdentifier::Eip1193,
                plan_params: plan,
            },
            WalletCallPayload {
                execution_context: telemetry_execution_context(),
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    session_binding: build_wallet_session_binding(Default::default()),
                    signing_request: Some(signing_request_for_base(83)),
                    signer_key_commitment: None,
                    pq_rotation_anchor: None,
                    presence_ticket: Some(make_presence_ticket(b"OPAQ_TKT_SECRET1")),
                    session_auth_token: None,
                }),
            },
        ))
    });

    // Assert
    let unselected_err = unselected_res.expect_err("unselected member must fail");
    let iso_err = iso_res.expect_err("forbidden secret must fail");
    let opaque_err = opaque_res.expect_err("opaque member error must fail");
    assert_eq!(
        unselected_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(b"UNSEL_TKT_SECRET"))
    );
    assert_eq!(
        iso_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(b"ISO_TKT_SECRET16"))
    );
    assert_eq!(
        opaque_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(b"OPAQ_TKT_SECRET1"))
    );

    let expectations = [
        (
            &unselected_tel,
            "value_refusal",
            "unselected_identifier(identifier=eip1193)",
            false,
        ),
        (
            &iso_tel,
            "value_refusal",
            "secret_isolation(forbidden_secret_material:material_kind=identity_signing_key,custody_class=custody_protected)",
            false,
        ),
        (
            &opaque_tel,
            "pre_effect_failure",
            "opaque_member_source",
            true,
        ),
    ];
    for (tel, expected_disp, expected_detail, expected_member_src) in expectations {
        let call_spans: Vec<&CapturedSpan> = tel
            .spans
            .iter()
            .filter(|s| s.name == "wallet_port.call_wallet")
            .collect();
        let call_events: Vec<&CapturedEvent> = tel
            .events
            .iter()
            .filter(|e| {
                e.fields.str_fields.get("message").map(String::as_str) == Some("wallet_call_error")
            })
            .collect();
        assert_eq!(call_spans.len(), 1);
        assert_eq!(call_events.len(), 1);
        let span = call_spans[0];
        let event = call_events[0];
        assert_call_span_identity(span, &expected_corr, &expected_stage, "eip1193");

        assert_eq!(event.level, Level::WARN);
        assert!(event.fields.u64_fields.contains_key("duration_micros"));
        assert_eq!(event.fields.str_field("disposition"), Some(expected_disp));
        assert_eq!(event.fields.str_field("member_id"), Some("eip1193"));
        assert_eq!(
            event.fields.str_field("refusal_detail"),
            Some(expected_detail)
        );
        assert_eq!(
            event.fields.bool_fields.get("has_member_source"),
            Some(&expected_member_src)
        );
        assert!(event.fields.debug_fields.is_empty());
        for sentinel in [
            "FORBIDDEN_KEY_16",
            "UNSEL_TKT_SECRET",
            "ISO_TKT_SECRET16",
            "OPAQ_TKT_SECRET1",
            "SampleWalletMemberError",
            "9001",
        ] {
            assert!(
                tel.spans
                    .iter()
                    .all(|s| !s.fields.contains_substring(sentinel))
            );
            assert!(
                tel.events
                    .iter()
                    .all(|e| !e.fields.contains_substring(sentinel))
            );
        }
    }
} // call_wallet_telemetry_emits_duration_micros_disposition_and_refusal_detail_on_errors
