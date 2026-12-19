//! Shared thread-local `tracing` telemetry harness, deterministic reference [`ISignaturePort`] double, and unit tests for [`super`] debug formatting, projections, and closed-set ordering (`CR-03`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::key_commitment::SignatureSchemeId;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::acceptance::{
    SignatureEmittedOutputForm, SignatureInputForms, SignatureSignInputForms,
    SignatureSigningCustodyForm, SignatureVerifyInputForms,
};
use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureIdentifier, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationConstructorParamsOverrides, SignatureVerificationFormDescriptor,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor, SigningKeyViewOverrides,
    SigningMaterialSlot, VerifyingKeyFormDescriptor, build_digital_signature_product,
    build_signature_stage_plan_params, build_signature_verification_product,
    build_signing_key_product, build_signing_key_view, build_single_use_signing_material,
};
use crate::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureVerifyInputOverrides,
    build_signature_sign_input, build_signature_verify_input,
};

use super::interface_contract::{TestPollReturn, TestUnitReturn};
use super::test_reference_port::{ReferenceFaultMode, ReferenceSignaturePort};
use super::{
    SignatureCallDeps, SignatureCallDepsOverrides, SignatureCallInput, SignatureCallOutput,
    SignatureCallParams, SignatureCallParamsOverrides, SignatureCallPayloadOverrides,
    SignatureConsumerContractSuccessReturnOverrides, SignatureContractCheckKind,
    SignatureContractRunnerParamsOverrides, SignatureProducerContractSuccessReturnOverrides,
    build_signature_call_deps, build_signature_call_params, build_signature_call_payload,
    build_signature_consumer_contract_success_return, build_signature_contract_runner_params,
    build_signature_producer_contract_success_return,
};

pub(super) fn poll_ready<T>(
    mut fut: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> TestPollReturn<T> {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0_u8..16_u8 {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return Ok(out);
        }
    }
    Err("test future did not resolve within 16 polls".into())
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedSpanRecord {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEventRecord {
    pub(super) level: Level,
    pub(super) active_span_name: Option<String>,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
pub(super) struct TelemetryStore {
    pub(super) spans: BTreeMap<u64, CapturedSpanRecord>,
    pub(super) entered_stack: Vec<u64>,
    pub(super) events: Vec<CapturedEventRecord>,
}

struct FieldMapVisitor<'a>(&'a mut BTreeMap<String, String>);

impl Visit for FieldMapVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
}

pub(super) struct ThreadLocalTelemetrySubscriber {
    next_id: AtomicU64,
    pub(super) store: Arc<Mutex<TelemetryStore>>,
}

pub(super) struct TelemetryCaptureBundle {
    pub(super) subscriber: ThreadLocalTelemetrySubscriber,
    pub(super) store: Arc<Mutex<TelemetryStore>>,
}

impl ThreadLocalTelemetrySubscriber {
    pub(super) fn new_bundle() -> TelemetryCaptureBundle {
        let store = Arc::new(Mutex::new(TelemetryStore::default()));
        TelemetryCaptureBundle {
            subscriber: Self {
                next_id: AtomicU64::new(1),
                store: Arc::clone(&store),
            },
            store,
        }
    }
}

impl Subscriber for ThreadLocalTelemetrySubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let raw_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut fields = BTreeMap::new();
        span.record(&mut FieldMapVisitor(&mut fields));
        if let Ok(mut guard) = self.store.lock() {
            guard.spans.insert(
                raw_id,
                CapturedSpanRecord {
                    name: span.metadata().name().to_owned(),
                    fields,
                    enter_count: 0,
                    exit_count: 0,
                },
            );
        }
        Id::from_u64(raw_id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        if let Ok(mut guard) = self.store.lock()
            && let Some(entry) = guard.spans.get_mut(&span.into_u64())
        {
            values.record(&mut FieldMapVisitor(&mut entry.fields));
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = BTreeMap::new();
        event.record(&mut FieldMapVisitor(&mut fields));
        if let Ok(mut guard) = self.store.lock() {
            let active_span_name = guard
                .entered_stack
                .last()
                .and_then(|id| guard.spans.get(id))
                .map(|s| s.name.clone());
            guard.events.push(CapturedEventRecord {
                level: *event.metadata().level(),
                active_span_name,
                fields,
            });
        }
    }

    fn enter(&self, span: &Id) {
        let id = span.into_u64();
        if let Ok(mut guard) = self.store.lock() {
            if let Some(entry) = guard.spans.get_mut(&id) {
                entry.enter_count = entry.enter_count.saturating_add(1);
            }
            guard.entered_stack.push(id);
        }
    }

    fn exit(&self, span: &Id) {
        let id = span.into_u64();
        if let Ok(mut guard) = self.store.lock() {
            if let Some(entry) = guard.spans.get_mut(&id) {
                entry.exit_count = entry.exit_count.saturating_add(1);
            }
            let _popped = guard.entered_stack.pop();
        }
    }
}

/// Covers: CR-03, BRANCH-CALL-DEBUG-SECRET-FREE
/// Contract: Debug formatting of SignatureCallDeps, SignatureCallInput, and SignatureCallPayload emits only sorted registered SignatureIdentifier keys and form descriptors with zero raw secret signing-key bytes.
/// Arrange: SignatureCallDeps registering Secp256k1 and MlDsa87 out of order, plus Persistent and SingleUse SignatureCallPayload values carrying ASCII marker secret bytes.
/// Act: format SignatureCallDeps, SignatureCallDepsOverrides, SignatureCallInput, and SignatureCallPayload via std::fmt::Debug.
/// Assert: SignatureCallDeps lists MlDsa87 ahead of Secp256k1, SignatureCallDepsOverrides lists MlDsa87, SignatureCallInput names MlDsa87IdentitySeed, and neither persistent nor single-use Debug output contains the ASCII marker secret bytes.
#[test]
fn debug_formatting_emits_sorted_member_keys_and_omits_secret_bytes() -> TestUnitReturn {
    // Arrange
    let secret_marker = b"CALL-UNIT-SECRET-KEY-MARKER-0123";
    let raw_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
        }),
        secret_bytes: Some(secret_marker.to_vec()),
    });
    let marked_view = build_signing_key_view(SigningKeyViewOverrides {
        signing_key_material: Some(raw_secret),
        ..SigningKeyViewOverrides::default()
    });
    let persistent_key = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(marked_view.clone()),
    });
    let single_use_key = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(marked_view),
    });
    let mut members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    let secp_port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
        declaration: super::test_reference_port::declaration_for_identifier(
            SignatureIdentifier::Secp256k1,
        ),
        fault_mode: super::test_reference_port::ReferenceFaultMode::None,
    });
    let mldsa_port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
        declaration: super::test_reference_port::declaration_for_identifier(
            SignatureIdentifier::MlDsa87,
        ),
        fault_mode: super::test_reference_port::ReferenceFaultMode::None,
    });
    members.insert(SignatureIdentifier::Secp256k1, secp_port);
    members.insert(SignatureIdentifier::MlDsa87, mldsa_port);
    let deps_overrides = SignatureCallDepsOverrides {
        members: Some(members),
    };
    let deps: SignatureCallDeps = build_signature_call_deps(deps_overrides.clone());
    let persistent_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: None,
        input: Some(SignatureCallInput::Sign(build_signature_sign_input(
            SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(persistent_key)),
                message: None,
            },
        ))),
    });
    let single_use_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: None,
        input: Some(SignatureCallInput::Sign(build_signature_sign_input(
            SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(single_use_key)),
                message: None,
            },
        ))),
    });

    // Act
    let overrides_debug = format!("{deps_overrides:?}");
    let deps_debug = format!("{deps:?}");
    let persistent_input_debug = format!("{:?}", persistent_payload.input);
    let persistent_payload_debug = format!("{persistent_payload:?}");
    let single_use_payload_debug = format!("{single_use_payload:?}");

    // Assert
    let mldsa_pos = deps_debug.find("MlDsa87").ok_or("missing MlDsa87 key")?;
    let secp_pos = deps_debug
        .find("Secp256k1")
        .ok_or("missing Secp256k1 key")?;
    assert!(mldsa_pos < secp_pos);
    assert!(overrides_debug.contains("MlDsa87"));
    assert!(persistent_input_debug.contains("MlDsa87IdentitySeed"));
    assert!(!persistent_input_debug.contains("CALL-UNIT-SECRET-KEY-MARKER-0123"));
    assert!(!persistent_payload_debug.contains("CALL-UNIT-SECRET-KEY-MARKER-0123"));
    assert!(!single_use_payload_debug.contains("CALL-UNIT-SECRET-KEY-MARKER-0123"));
    Ok(())
} // debug_formatting_emits_sorted_member_keys_and_omits_secret_bytes

/// Covers: CR-03, BRANCH-CALL-INPUT-SIGN-PROJECTIONS-AND-RECOVERY
/// Contract: SignatureCallInput::Sign projects SignatureOperationKind::Sign and persistent or single-use SignatureSignInputForms without consuming single-use custody, and into_unconsumed_signing_material recovers Some only for SingleUse.
/// Arrange: one Persistent SignatureCallInput::Sign and two equal SingleUse SignatureCallInput::Sign values under MlDsa87IdentitySeed.
/// Act: inspect operation() and input_forms() on both custody forms, then consume via into_unconsumed_signing_material().
/// Assert: operation is Sign, custody forms match for_persistent_key and for_single_use_key, persistent recovery returns None, and single-use recovery returns Some equal to the expected SingleUseSigningMaterial.
#[test]
fn sign_call_input_projects_forms_and_recovers_single_use_material() {
    // Arrange
    let persistent_input = SignatureCallInput::Sign(build_signature_sign_input(
        SignatureSignInputOverrides::default(),
    ));
    let su_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());
    let expected_su =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());
    let single_use_input =
        SignatureCallInput::Sign(build_signature_sign_input(SignatureSignInputOverrides {
            signing_material: Some(SigningMaterialSlot::SingleUse(su_material)),
            message: None,
        }));

    // Act
    let persistent_op = persistent_input.operation();
    let persistent_forms = persistent_input.input_forms();
    let persistent_recovered = persistent_input.into_unconsumed_signing_material();
    let su_op = single_use_input.operation();
    let su_forms = single_use_input.input_forms();
    let su_recovered = single_use_input.into_unconsumed_signing_material();

    // Assert
    assert_eq!(persistent_op, SignatureOperationKind::Sign);
    assert_eq!(
        persistent_forms,
        SignatureInputForms::Sign(SignatureSignInputForms {
            signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(
                SigningKeyFormDescriptor::MlDsa87IdentitySeed
            ),
            message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        })
    );
    assert_eq!(persistent_recovered, None);
    assert_eq!(su_op, SignatureOperationKind::Sign);
    assert_eq!(
        su_forms,
        SignatureInputForms::Sign(SignatureSignInputForms {
            signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            signing_custody_form: SignatureSigningCustodyForm::for_single_use_key(
                SigningKeyFormDescriptor::MlDsa87IdentitySeed
            ),
            message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        })
    );
    assert_eq!(su_recovered, Some(expected_su));
} // sign_call_input_projects_forms_and_recovers_single_use_material

/// Covers: CR-03, BRANCH-CALL-INPUT-VERIFY-PROJECTIONS
/// Contract: SignatureCallInput::Verify projects SignatureOperationKind::Verify and explicit VerifyingKeyFormDescriptor in SignatureVerifyInputForms (including Secp256k1 without public-key recovery), and returns None from into_unconsumed_signing_material.
/// Arrange: SignatureCallInput::Verify constructed for Secp256k1 with explicit VerifyingKeyFormDescriptor::Secp256k1.
/// Act: inspect operation() and input_forms(), then consume via into_unconsumed_signing_material().
/// Assert: operation is Verify, input_forms carries VerifyingKeyFormDescriptor::Secp256k1, BaseChainExplicitContextIntent, and DigitalSignatureFormDescriptor::Secp256k1, and recovery is None.
#[test]
fn verify_call_input_projects_explicit_verifying_key_forms_and_no_recovery() {
    // Arrange
    let secp_vk = crate::declaration::build_verifying_key_product(
        crate::declaration::VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(VerifyingKeyFormDescriptor::Secp256k1),
            view: None,
        },
    );
    let verify_input = SignatureCallInput::Verify(build_signature_verify_input(
        SignatureVerifyInputOverrides {
            verifying_key: Some(secp_vk),
            message: None,
            signature: None,
        },
    ));

    // Act
    let op = verify_input.operation();
    let forms = verify_input.input_forms();
    let recovered = verify_input.into_unconsumed_signing_material();

    // Assert
    assert_eq!(op, SignatureOperationKind::Verify);
    assert_eq!(
        forms,
        SignatureInputForms::Verify(SignatureVerifyInputForms {
            verifying_key_form: VerifyingKeyFormDescriptor::Secp256k1,
            message_form: SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            signature_form: DigitalSignatureFormDescriptor::Secp256k1,
        })
    );
    assert_eq!(recovered, None);
} // verify_call_input_projects_explicit_verifying_key_forms_and_no_recovery

/// Covers: CR-03, BRANCH-CALL-OUTPUT-PROJECTIONS
/// Contract: SignatureCallOutput projects operation(), emitted_form(), and scheme_id() across DigitalSignature and VerificationReceipt variants.
/// Arrange: DigitalSignature(CompositeMlDsa87P384) and VerificationReceipt(EcdsaP256) SignatureCallOutput values.
/// Act: evaluate operation(), emitted_form(), and scheme_id() on both variants.
/// Assert: DigitalSignature reports Sign, DigitalSignature(CompositeMlDsa87P384), and CompositeMlDsa87EcdsaP384Sha512; VerificationReceipt reports Verify, VerificationReceipt(EcdsaP256), and EcdsaP256.
#[test]
fn call_output_projects_operation_emitted_form_and_scheme_id() {
    // Arrange
    let sig_output = SignatureCallOutput::DigitalSignature(build_digital_signature_product(
        DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::CompositeMlDsa87P384),
            view: None,
        },
    ));
    let receipt_output = SignatureCallOutput::VerificationReceipt(
        build_signature_verification_product(SignatureVerificationConstructorParamsOverrides {
            form_descriptor: Some(SignatureVerificationFormDescriptor::EcdsaP256),
            view: None,
        }),
    );

    // Act
    let sig_op = sig_output.operation();
    let sig_form = sig_output.emitted_form();
    let sig_scheme = sig_output.scheme_id();
    let ver_op = receipt_output.operation();
    let ver_form = receipt_output.emitted_form();
    let ver_scheme = receipt_output.scheme_id();

    // Assert
    assert_eq!(sig_op, SignatureOperationKind::Sign);
    assert_eq!(
        sig_form,
        SignatureEmittedOutputForm::DigitalSignature(
            DigitalSignatureFormDescriptor::CompositeMlDsa87P384
        )
    );
    assert_eq!(
        sig_scheme,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
    );
    assert_eq!(ver_op, SignatureOperationKind::Verify);
    assert_eq!(
        ver_form,
        SignatureEmittedOutputForm::VerificationReceipt(
            SignatureVerificationFormDescriptor::EcdsaP256
        )
    );
    assert_eq!(ver_scheme, SignatureSchemeId::EcdsaP256);
} // call_output_projects_operation_emitted_form_and_scheme_id

/// Covers: CR-03, BRANCH-CLOSED-SET-ORDER
/// Contract: SignatureContractCheckKind::ALL and ReferenceFaultMode variants ascend strictly under Ord and match BTreeSet iteration, and ordered struct bundles (SignatureCallParams, SignatureContractRunnerParams, SignatureProducerContractSuccessReturn, SignatureConsumerContractSuccessReturn) order deterministically by their fields in declared order.
/// Arrange: SignatureContractCheckKind::ALL reversed into BTreeSet, one sample of each ReferenceFaultMode variant in declared order plus single-field parameter pairs, and pairs of each ordered struct bundle differing in one field.
/// Act: compare adjacent variants and struct pairs via Ord and collect into BTreeSet.
/// Assert: SignatureContractCheckKind::ALL and ReferenceFaultMode variants are strictly ascending and match BTreeSet order, and every single-field variation orders deterministically.
#[test]
fn closed_set_and_ordered_bundles_satisfy_canonical_total_order() {
    // Arrange
    let mut reversed_kinds: Vec<SignatureContractCheckKind> =
        SignatureContractCheckKind::ALL.to_vec();
    reversed_kinds.reverse();
    let ordered_set: BTreeSet<SignatureContractCheckKind> = reversed_kinds.into_iter().collect();

    let fault_variants = [
        ReferenceFaultMode::None,
        ReferenceFaultMode::FailSignWhenMessageAtLeastBytes(4),
        ReferenceFaultMode::FailVerifyWhenMessageAtLeastBytes(4),
        ReferenceFaultMode::EmitWrongSchemeSignatureOutput,
        ReferenceFaultMode::EmitCorruptSignatureWireBytes,
        ReferenceFaultMode::AcceptOutsideContextBounds,
        ReferenceFaultMode::AcceptMalformedInputsWithDefaultOutput,
        ReferenceFaultMode::ReturnPreEffectOnMalformedInsteadOfValueRefusal,
        ReferenceFaultMode::DropSingleUseMaterialOnSignRefusal,
        ReferenceFaultMode::SimulateHedgedEntropyPreEffectFailure,
    ];
    let mut reversed_faults = fault_variants.to_vec();
    reversed_faults.reverse();
    let ordered_fault_set: BTreeSet<ReferenceFaultMode> = reversed_faults.into_iter().collect();
    let sign_fault_low = ReferenceFaultMode::FailSignWhenMessageAtLeastBytes(4);
    let sign_fault_high = ReferenceFaultMode::FailSignWhenMessageAtLeastBytes(8);
    let verify_fault_low = ReferenceFaultMode::FailVerifyWhenMessageAtLeastBytes(4);
    let verify_fault_high = ReferenceFaultMode::FailVerifyWhenMessageAtLeastBytes(8);

    let call_params_low: SignatureCallParams =
        build_signature_call_params(SignatureCallParamsOverrides {
            identifier: Some(SignatureIdentifier::MlDsa87),
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Sign),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        });
    let call_params_mid = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: Some(SignatureIdentifier::MlDsa87),
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let call_params_high = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: Some(SignatureIdentifier::Ed25519),
        plan_params: Some(call_params_low.plan_params.clone()),
    });

    let runner_low =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            proptest_cases_per_form: Some(4),
            deterministic_seed: Some([1_u8; 32]),
            ..SignatureContractRunnerParamsOverrides::default()
        });
    let runner_high =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            proptest_cases_per_form: Some(8),
            deterministic_seed: Some([1_u8; 32]),
            ..SignatureContractRunnerParamsOverrides::default()
        });

    let prod_low = build_signature_producer_contract_success_return(
        SignatureProducerContractSuccessReturnOverrides {
            replayed_regressions: Some(1),
            verified_sign_outputs: Some(4),
            ..SignatureProducerContractSuccessReturnOverrides::default()
        },
    );
    let prod_high = build_signature_producer_contract_success_return(
        SignatureProducerContractSuccessReturnOverrides {
            replayed_regressions: Some(2),
            verified_sign_outputs: Some(4),
            ..SignatureProducerContractSuccessReturnOverrides::default()
        },
    );

    let cons_low = build_signature_consumer_contract_success_return(
        SignatureConsumerContractSuccessReturnOverrides {
            verified_bound_checks: Some(4),
            ..SignatureConsumerContractSuccessReturnOverrides::default()
        },
    );
    let cons_high = build_signature_consumer_contract_success_return(
        SignatureConsumerContractSuccessReturnOverrides {
            verified_bound_checks: Some(8),
            ..SignatureConsumerContractSuccessReturnOverrides::default()
        },
    );

    // Act
    let collected_kinds: Vec<SignatureContractCheckKind> = ordered_set.into_iter().collect();
    let collected_faults: Vec<ReferenceFaultMode> = ordered_fault_set.into_iter().collect();

    // Assert
    assert!(
        SignatureContractCheckKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(collected_kinds, SignatureContractCheckKind::ALL.to_vec());
    assert!(fault_variants.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(collected_faults, fault_variants.to_vec());
    assert!(sign_fault_low < sign_fault_high);
    assert!(verify_fault_low < verify_fault_high);
    assert!(call_params_low < call_params_mid);
    assert!(call_params_mid < call_params_high);
    assert!(runner_low < runner_high);
    assert!(prod_low < prod_high);
    assert!(cons_low < cons_high);
} // closed_set_and_ordered_bundles_satisfy_canonical_total_order
