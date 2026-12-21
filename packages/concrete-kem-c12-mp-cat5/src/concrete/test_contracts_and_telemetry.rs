//! Reusable `kem-port` `call_kem`, `run_kem_producer_contract`, `run_kem_consumer_contract`, and secret-free `tracing` observability tests for [`super::C12MpCat5Kem`].

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use kem_port::call::{
    KemCallDepsOverrides, KemCallParamsOverrides, KemCallPayloadOverrides,
    KemConsumerContractDepsOverrides, KemConsumerContractParamsOverrides,
    KemConsumerContractPayloadOverrides, KemInvocationEnvelope, KemMemberMap, KemPortMember,
    KemProducerContractDepsOverrides, KemProducerContractParamsOverrides,
    KemProducerContractPayloadOverrides, build_kem_call_deps, build_kem_call_params,
    build_kem_call_payload, build_kem_consumer_contract_deps, build_kem_consumer_contract_params,
    build_kem_consumer_contract_payload, build_kem_producer_contract_deps,
    build_kem_producer_contract_params, build_kem_producer_contract_payload, call_kem,
    run_kem_consumer_contract, run_kem_producer_contract,
};
use kem_port::declaration::{
    KemIdentifier, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use kem_port::error::KemError;
use kem_port::port::{
    IKemPort, KemPortInput, KemPortOutput, KemPublisherSetupSeedOverrides, KemSetupInputOverrides,
    KemSetupParamsOverrides, KemSetupPayloadOverrides, KemSetupSeedSource,
    build_kem_publisher_setup_seed, build_kem_setup_input, build_kem_setup_params,
    build_kem_setup_payload,
};
use protocol_products::credential_forms::IdentityScope;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use super::test::{
    WiredHashingCollaborator, WiredKdfCollaborator, poll_ready, real_hashing_deps, real_kdf_deps,
};
use super::{
    C12_MP_CAT5_OP_SPAN_NAME, C12MpCat5KemConstructorParamsOverrides, build_c12_mp_cat5_kem,
};

struct CapturedTelemetry {
    spans: Vec<String>,
    events: Vec<String>,
}

struct FieldRecorder {
    text: String,
}

impl Visit for FieldRecorder {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        let _ = write!(self.text, " {}={value:?}", field.name());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        use std::fmt::Write;
        let _ = write!(self.text, " {}={value}", field.name());
    }
}

static GLOBAL_IDLE_INTEREST_SUBSCRIBER: OnceLock<()> = OnceLock::new();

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

fn ensure_idle_interest_subscriber() {
    GLOBAL_IDLE_INTEREST_SUBSCRIBER.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
}

struct CapturingSubscriber {
    state: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for CapturingSubscriber {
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
        let mut recorder = FieldRecorder {
            text: span.metadata().name().to_owned(),
        };
        span.record(&mut recorder);
        if let Ok(mut guard) = self.state.lock() {
            guard.spans.push(recorder.text);
        }
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut recorder = FieldRecorder {
            text: event.metadata().level().as_str().to_owned(),
        };
        event.record(&mut recorder);
        if let Ok(mut guard) = self.state.lock() {
            guard.events.push(recorder.text);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Covers: CD-08, CR-08, E93, R01, R09, BRANCH-SETUP-SUCCESS, BRANCH-ISSUE-SUCCESS-COMMITTED, BRANCH-REISSUE-SUCCESS-COMMITTED, BRANCH-ENCAPSULATE-SUCCESS, BRANCH-DECAPSULATE-SUCCESS
/// Contract: C12MpCat5Kem passes the reusable kem-port run_kem_producer_contract runner over real CtMerkle, Kmac256, and EntropyPortSubstitute collaborators.
/// Arrange: Arc<dyn IKemPort> wrapping a real SubgaussianFo C12MpCat5Kem and KemProducerContractParams with cases_per_scope = 1.
/// Act: execute run_kem_producer_contract via poll_ready.
/// Assert: resolves to Ok with identifier == KemIdentifier::C12MpCat5 and executed_cases == 1.
#[test]
fn concrete_passes_kem_port_producer_contract_runner() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let declaration = kem.kem_declaration().clone();
    let member: KemPortMember = Arc::new(kem);

    // Act
    let outcome_result = poll_ready(pin!(run_kem_producer_contract(
        &build_kem_producer_contract_deps(KemProducerContractDepsOverrides {
            member: Some(member),
        }),
        build_kem_producer_contract_params(KemProducerContractParamsOverrides {
            declaration: Some(declaration),
            cases_per_scope: Some(1),
            deterministic_seed: Some(0xC125_0001_u64),
        }),
        build_kem_producer_contract_payload(KemProducerContractPayloadOverrides::default()),
    )));

    // Assert
    assert!(
        outcome_result.is_ok(),
        "C12MpCat5Kem must pass run_kem_producer_contract: {outcome_result:?}"
    );
    if let Ok(outcome) = outcome_result {
        assert_eq!(outcome.identifier, KemIdentifier::C12MpCat5);
        assert_eq!(outcome.replayed_regressions, 0);
        assert_eq!(outcome.executed_cases, 1);
    }
} // concrete_passes_kem_port_producer_contract_runner

/// Covers: CD-08, CR-08, E93, BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL, BRANCH-SETUP-SUCCESS
/// Contract: C12MpCat5Kem executes through call_kem and IKemPort::setup inside the tracing::Instrument-attached "concrete_kem_c12_mp_cat5.op" span, emitting secret-free ok and err outcome events with duration_micros metadata without leaking publisher derivation seed bytes.
/// Arrange: real C12MpCat5Kem registered in KemCallDeps under KemIdentifier::C12MpCat5, a thread-local tracing subscriber, a sentinel PublisherDerived seed carrying ASCII marker bytes, one valid Asset Setup through call_kem, and one invalid Entitlement Setup directly on C12MpCat5Kem::setup.
/// Act: invoke call_kem on the valid Asset payload and IKemPort::setup on the invalid Entitlement payload inside tracing::subscriber::with_default.
/// Assert: Asset Setup succeeds via call_kem, Entitlement Setup equals whole KemError::from_receipt_form_refusal, captured spans include "concrete_kem_c12_mp_cat5.op", captured events record both outcome=ok and outcome=err with duration_micros metadata, and zero captured span or event text contains the sentinel secret bytes.
#[test]
fn call_kem_dispatch_emits_secret_free_tracing_span_and_outcome_events() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let mut members: KemMemberMap = BTreeMap::new();
    let member: KemPortMember = Arc::new(kem.clone());
    members.insert(KemIdentifier::C12MpCat5, member);
    let deps = build_kem_call_deps(KemCallDepsOverrides {
        members: Some(members),
    });
    let sentinel_text = "SECRET_CANARY_SEED_BYTES_DO_NOT_LOG_64_BYTES_LONG_0123456789ABCD";
    let sentinel = sentinel_text.as_bytes();
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: sentinel.len(),
        }),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let err_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: sentinel.len(),
        }),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let state = Arc::new(Mutex::new(CapturedTelemetry {
        spans: Vec::new(),
        events: Vec::new(),
    }));
    let subscriber = CapturingSubscriber {
        state: Arc::clone(&state),
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    ensure_idle_interest_subscriber();
    let (ok_res, err_res) = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let ok_res = poll_ready(pin!(call_kem(
            &deps,
            build_kem_call_params(KemCallParamsOverrides::default()),
            build_kem_call_payload(KemCallPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Setup(
                    build_kem_setup_input(KemSetupInputOverrides {
                        seed_source: Some(KemSetupSeedSource::PublisherDerived(
                            build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                                asset_derivation_seed: Some(seed),
                            }),
                        )),
                    }),
                ))),
            }),
        )));
        let err_res = poll_ready(pin!(kem.setup(
            build_kem_setup_params(KemSetupParamsOverrides {
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Setup),
                    identity_scope: Some(IdentityScope::Entitlement),
                    delivery_purpose: Some(None),
                })),
            }),
            build_kem_setup_payload(KemSetupPayloadOverrides {
                idempotency_key: Some(key),
                input: Some(build_kem_setup_input(KemSetupInputOverrides {
                    seed_source: Some(KemSetupSeedSource::PublisherDerived(
                        build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                            asset_derivation_seed: Some(err_seed),
                        }),
                    )),
                })),
            }),
        )));
        (ok_res, err_res)
    });

    // Assert
    assert!(matches!(ok_res, Ok(KemPortOutput::Setup(_))));
    assert_eq!(
        err_res,
        Err(KemError::from_receipt_form_refusal(
            KemOperation::Setup,
            None,
            None,
        ))
    );
    let guard_result = state.lock();
    assert!(guard_result.is_ok(), "telemetry mutex unpoisoned");
    if let Ok(guard) = guard_result {
        assert!(
            guard
                .spans
                .iter()
                .any(|s| s.starts_with(C12_MP_CAT5_OP_SPAN_NAME))
        );
        assert!(
            guard
                .events
                .iter()
                .any(|e| e.contains("outcome=ok") && e.contains("duration_micros="))
        );
        assert!(
            guard
                .events
                .iter()
                .any(|e| e.contains("outcome=err") && e.contains("duration_micros="))
        );
        for line in guard.spans.iter().chain(guard.events.iter()) {
            assert!(!line.contains(sentinel_text));
        }
    }
} // call_kem_dispatch_emits_secret_free_tracing_span_and_outcome_events

/// Covers: CD-08, CR-08, E93, BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL, BRANCH-ISSUE-PRE-DECODE-RECEIPT-REFUSAL, BRANCH-REISSUE-PRE-DECODE-SCOPE-GRANT-OR-SLOT-REFUSAL, BRANCH-ENCAPSULATE-PRE-DECODE-RECEIPT-REFUSAL, BRANCH-DECAPSULATE-PRE-DECODE-RECEIPT-REFUSAL
/// Contract: C12MpCat5Kem is verified against the reusable kem-port run_kem_consumer_contract runner.
/// Arrange: Arc<dyn IKemPort> wrapping a real SubgaussianFo C12MpCat5Kem and KemConsumerContractParams with cases_per_check = 1.
/// Act: execute run_kem_consumer_contract via poll_ready.
/// Assert: resolves to Ok with identifier == KemIdentifier::C12MpCat5 and executed_cases == 5.
#[test]
fn concrete_passes_kem_port_consumer_contract_runner() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let declaration = kem.kem_declaration().clone();
    let member: KemPortMember = Arc::new(kem);

    // Act
    let outcome_result = poll_ready(pin!(run_kem_consumer_contract(
        &build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
            member: Some(member),
        }),
        build_kem_consumer_contract_params(KemConsumerContractParamsOverrides {
            declaration: Some(declaration),
            cases_per_check: Some(1),
            deterministic_seed: Some(0xC125_0002_u64),
        }),
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides::default()),
    )));

    // Assert
    assert!(
        outcome_result.is_ok(),
        "C12MpCat5Kem must pass run_kem_consumer_contract: {outcome_result:?}"
    );
    if let Ok(outcome) = outcome_result {
        assert_eq!(outcome.identifier, KemIdentifier::C12MpCat5);
        assert_eq!(outcome.replayed_regressions, 0);
        assert_eq!(outcome.executed_cases, 5);
    }
} // concrete_passes_kem_port_consumer_contract_runner
