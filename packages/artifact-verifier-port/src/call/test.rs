//! Unit tests covering closed-set `Ord`/`ALL`, identifier spellings, secret-free and port-safe `Debug` formatting, and structured `tracing` telemetry for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    SingleUseTicketRequirement, build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signed_artifact_bundle,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{ConfigurableTestPort, TestPortFault, poll_send_future};
use super::{
    ArtifactVerifierAttestationViolation, ArtifactVerifierCallDepsConstructorParamsOverrides,
    ArtifactVerifierCallDepsErrorConstructorParamsOverrides, ArtifactVerifierCallParamsOverrides,
    ArtifactVerifierCallPayloadOverrides, ArtifactVerifierConsumerCaseGroup,
    ArtifactVerifierConsumerContractSuccessReturnOverrides,
    ArtifactVerifierProducerContractSuccessReturnOverrides,
    EmptyArtifactVerifierCallDepsParamsOverrides, RegisteredArtifactVerifierMemberOverrides,
    RegisteredArtifactVerifierMemberParamsOverrides,
    SingleArtifactVerifierMemberDepsParamsOverrides, build_artifact_verifier_call_deps,
    build_artifact_verifier_call_deps_constructor_params, build_artifact_verifier_call_deps_error,
    build_artifact_verifier_call_deps_error_constructor_params,
    build_artifact_verifier_call_params, build_artifact_verifier_call_payload,
    build_artifact_verifier_consumer_contract_success_return,
    build_artifact_verifier_producer_contract_success_return,
    build_empty_artifact_verifier_call_deps_params, build_registered_artifact_verifier_member,
    build_registered_artifact_verifier_member_params,
    build_single_artifact_verifier_member_deps_params, call_artifact_verifier,
};

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// Contract: closed-set `ALL` arrays and ordered composite structs rank in strictly ascending derived `Ord` and `BTreeSet` iteration order.
/// Arrange: `ArtifactVerifierAttestationViolation::ALL`, `ArtifactVerifierConsumerCaseGroup::ALL`, and distinct ordered instances of `ArtifactVerifierCallDepsErrorConstructorParams`, `ArtifactVerifierCallDepsError`, `ArtifactVerifierProducerContractSuccessReturn`, and `ArtifactVerifierConsumerContractSuccessReturn`.
/// Act: compare adjacent pairs with `<` and insert reversed slices into `BTreeSet`s.
/// Assert: every adjacent pair satisfies `left < right` and every `BTreeSet` iteration yields the exact ascending sequence.
#[test]
fn closed_sets_and_ordered_structs_follow_canonical_ascending_order() {
    // Arrange
    let violations = ArtifactVerifierAttestationViolation::ALL;
    let groups = ArtifactVerifierConsumerCaseGroup::ALL;
    let err_params = [
        build_artifact_verifier_call_deps_error_constructor_params(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides::default(),
        ),
        build_artifact_verifier_call_deps_error_constructor_params(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                declared_identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                ..Default::default()
            },
        ),
        build_artifact_verifier_call_deps_error_constructor_params(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                map_key: Some(ArtifactVerifierIdentifier::Authenticode),
                declared_identifier: Some(ArtifactVerifierIdentifier::Sigstore),
            },
        ),
    ];
    let errors = [
        build_artifact_verifier_call_deps_error(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides::default(),
        ),
        build_artifact_verifier_call_deps_error(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                declared_identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                ..Default::default()
            },
        ),
        build_artifact_verifier_call_deps_error(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                map_key: Some(ArtifactVerifierIdentifier::Authenticode),
                declared_identifier: Some(ArtifactVerifierIdentifier::Sigstore),
            },
        ),
    ];
    let prod_returns = [
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides::default(),
        ),
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides {
                committed_single_use_ticket_count: Some(1),
                ..Default::default()
            },
        ),
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides {
                verified_case_count: Some(2),
                ..Default::default()
            },
        ),
    ];
    let cons_returns = [
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides::default(),
        ),
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides {
                recovered_single_use_ticket_count: Some(2),
                ..Default::default()
            },
        ),
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides {
                accepted_case_count: Some(2),
                ..Default::default()
            },
        ),
    ];

    // Act
    let empty_params_set = BTreeSet::from([
        build_empty_artifact_verifier_call_deps_params(
            EmptyArtifactVerifierCallDepsParamsOverrides::default(),
        ),
        build_empty_artifact_verifier_call_deps_params(
            EmptyArtifactVerifierCallDepsParamsOverrides::default(),
        ),
    ]);
    let v_set: BTreeSet<_> = violations.into_iter().rev().collect();
    let g_set: BTreeSet<_> = groups.into_iter().rev().collect();
    let ep_set: BTreeSet<_> = err_params.into_iter().rev().collect();
    let e_set: BTreeSet<_> = errors.into_iter().rev().collect();
    let pr_set: BTreeSet<_> = prod_returns.into_iter().rev().collect();
    let cr_set: BTreeSet<_> = cons_returns.into_iter().rev().collect();

    // Assert
    assert_eq!(empty_params_set.len(), 1);
    for pair in violations.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in groups.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in err_params.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in errors.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in prod_returns.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in cons_returns.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(v_set.into_iter().collect::<Vec<_>>(), violations.to_vec());
    assert_eq!(g_set.into_iter().collect::<Vec<_>>(), groups.to_vec());
    assert_eq!(ep_set.into_iter().collect::<Vec<_>>(), err_params.to_vec());
    assert_eq!(e_set.into_iter().collect::<Vec<_>>(), errors.to_vec());
    assert_eq!(
        pr_set.into_iter().collect::<Vec<_>>(),
        prod_returns.to_vec()
    );
    assert_eq!(
        cr_set.into_iter().collect::<Vec<_>>(),
        cons_returns.to_vec()
    );
} // closed_sets_and_ordered_structs_follow_canonical_ascending_order

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CONTRACT-IDENTIFIER-SPELLING
/// Contract: `name(self)` maps every closed variant of `ArtifactVerifierAttestationViolation` and `ArtifactVerifierConsumerCaseGroup` to its distinct canonical snake-case spelling.
/// Arrange: complete `ALL` arrays of `ArtifactVerifierAttestationViolation` and `ArtifactVerifierConsumerCaseGroup` paired with independent expected static spellings.
/// Act: collect `variant.name()` for every variant in both enums.
/// Assert: every variant yields its exact expected spelling and all spellings within each enum are distinct.
#[test]
fn contract_identifiers_expose_distinct_canonical_snake_case_spellings() {
    // Arrange
    let expected_violations = [
        (
            ArtifactVerifierAttestationViolation::VerifierIdentity,
            "verifier_identity",
        ),
        (
            ArtifactVerifierAttestationViolation::TargetMatrix,
            "target_matrix",
        ),
        (
            ArtifactVerifierAttestationViolation::ReleaseVersion,
            "release_version",
        ),
        (
            ArtifactVerifierAttestationViolation::ArtifactDigestOrLength,
            "artifact_digest_or_length",
        ),
        (
            ArtifactVerifierAttestationViolation::SignerBinding,
            "signer_binding",
        ),
        (
            ArtifactVerifierAttestationViolation::SignerLifecycle,
            "signer_lifecycle",
        ),
        (
            ArtifactVerifierAttestationViolation::CompatibilitySuite,
            "compatibility_suite",
        ),
    ];
    let expected_groups = [
        (ArtifactVerifierConsumerCaseGroup::Accepted, "accepted"),
        (
            ArtifactVerifierConsumerCaseGroup::UnacceptedForm,
            "unaccepted_form",
        ),
        (
            ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            "boundary_refusal",
        ),
        (
            ArtifactVerifierConsumerCaseGroup::MalformedOrInvalidValue,
            "malformed_or_invalid_value",
        ),
    ];

    // Act
    let v_names: Vec<_> = ArtifactVerifierAttestationViolation::ALL
        .iter()
        .map(|v| (*v, v.name()))
        .collect();
    let g_names: Vec<_> = ArtifactVerifierConsumerCaseGroup::ALL
        .iter()
        .map(|g| (*g, g.name()))
        .collect();
    let unique_v: BTreeSet<_> = v_names.iter().map(|(_, n)| *n).collect();
    let unique_g: BTreeSet<_> = g_names.iter().map(|(_, n)| *n).collect();

    // Assert
    assert_eq!(v_names, expected_violations.to_vec());
    assert_eq!(g_names, expected_groups.to_vec());
    assert_eq!(unique_v.len(), expected_violations.len());
    assert_eq!(unique_g.len(), expected_groups.len());
} // contract_identifiers_expose_distinct_canonical_snake_case_spellings

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CALL-DIAGNOSTICS-SECRET-AND-PORT-SAFE
/// Contract: `Debug` across registration, deps, and `ArtifactVerifierCallPayload` renders identifier/declaration/descriptor metadata alone without requiring `Debug` on `dyn IArtifactVerifierPort` or emitting raw secret or single-use bytes.
/// Arrange: `RegisteredArtifactVerifierMemberParams`, `RegisteredArtifactVerifierMember`, `ArtifactVerifierCallDepsConstructorParams`, `ArtifactVerifierCallDeps`, and two `ArtifactVerifierCallPayload` instances carrying ASCII secret marker `"RAW_SECRET_MARKER_99"` and public nonce `"RAW_PUBLIC_NONCE_88"`.
/// Act: format each value via `std::fmt::Debug`.
/// Assert: every Debug string includes its type/identifier metadata and omits both `"RAW_SECRET_MARKER_99"` and `"RAW_PUBLIC_NONCE_88"`.
#[test]
fn debug_formatting_across_call_types_is_port_safe_and_secret_free() {
    // Arrange
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let member_params = build_registered_artifact_verifier_member_params(
        Arc::clone(&port),
        RegisteredArtifactVerifierMemberParamsOverrides::default(),
    );
    let member = build_registered_artifact_verifier_member(
        Arc::clone(&port),
        RegisteredArtifactVerifierMemberOverrides::default(),
    );
    let single_params = build_single_artifact_verifier_member_deps_params(
        port,
        SingleArtifactVerifierMemberDepsParamsOverrides::default(),
    );
    let deps_params = build_artifact_verifier_call_deps_constructor_params(
        ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                member.clone(),
            )])),
        },
    );
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                member.clone(),
            )])),
        });
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: b"RAW_SECRET_MARKER_99".len(),
    };
    let secret_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                secret_form,
                            }),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(b"RAW_SECRET_MARKER_99".to_vec()),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let public_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    single_use_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                                material_kind:
                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                declared_byte_length: b"RAW_PUBLIC_NONCE_88".len(),
                            }),
                            material: Some(SingleUseMaterial::Public(
                                b"RAW_PUBLIC_NONCE_88".to_vec(),
                            )),
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let mp_dbg = format!("{member_params:?}");
    let m_dbg = format!("{member:?}");
    let sm_dbg = format!("{single_params:?}");
    let dp_dbg = format!("{deps_params:?}");
    let d_dbg = format!("{deps:?}");
    let sp_dbg = format!("{secret_payload:?}");
    let pp_dbg = format!("{public_payload:?}");

    // Assert
    assert!(mp_dbg.contains("RegisteredArtifactVerifierMemberParams"));
    assert!(mp_dbg.contains("sigstore"));
    assert!(m_dbg.contains("RegisteredArtifactVerifierMember"));
    assert!(m_dbg.contains("sigstore"));
    assert!(sm_dbg.contains("SingleArtifactVerifierMemberDepsParams"));
    assert!(sm_dbg.contains("sigstore"));
    assert!(dp_dbg.contains("ArtifactVerifierCallDepsConstructorParams"));
    assert!(dp_dbg.contains("sigstore"));
    assert!(d_dbg.contains("ArtifactVerifierCallDeps"));
    assert!(d_dbg.contains("sigstore"));
    assert!(sp_dbg.contains("ArtifactVerifierCallPayload"));
    assert!(sp_dbg.contains("VerificationSecret"));
    assert!(!sp_dbg.contains("RAW_SECRET_MARKER_99"));
    assert!(pp_dbg.contains("PresenceConfirmationNonce"));
    assert!(!pp_dbg.contains("RAW_PUBLIC_NONCE_88"));
} // debug_formatting_across_call_types_is_port_safe_and_secret_free

#[derive(Clone, Debug, Default)]
struct CapturedFields {
    strings: BTreeMap<String, String>,
    u64s: BTreeMap<String, u64>,
    bools: BTreeMap<String, bool>,
}

impl Visit for CapturedFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.strings
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64s.insert(field.name().to_owned(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bools.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.strings
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Default)]
struct CaptureState {
    spans: Vec<(String, CapturedFields)>,
    events: Vec<CapturedFields>,
}

struct CaptureSubscriber {
    next_id: AtomicU64,
    state: Arc<Mutex<CaptureState>>,
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut fields = CapturedFields::default();
        span.record(&mut fields);
        if let Ok(mut guard) = self.state.lock() {
            guard
                .spans
                .push((span.metadata().name().to_owned(), fields));
        }
        Id::from_u64(self.next_id.fetch_add(1, Ordering::SeqCst))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = CapturedFields::default();
        event.record(&mut fields);
        if let Ok(mut guard) = self.state.lock() {
            guard.events.push(fields);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CALL-RECEIPT-SLOT-FORM-REFUSED, BRANCH-CALL-VERIFIED-ATTESTATION-EMITTED
/// Contract: `call_artifact_verifier` attaches the `artifact_verifier_call` span and emits structured `Ok` and `Err` outcome events carrying `duration_micros`, `disposition`, and secret-free `refusal_detail` identifiers/form descriptors.
/// Arrange: thread-scoped `CaptureSubscriber`, conforming `Sigstore` deps, a valid `Sigstore` payload, and an incompatible `AuthenticodeSignedBinary` payload carrying secret ticket `"TELEM_SECRET_16!"`.
/// Act: execute `call_artifact_verifier` for both payloads under `tracing::subscriber::with_default`.
/// Assert: both spans record `verifier == "sigstore"`, `execution_scope == "stage_execution"`, and correlation/stage digests; both events record `duration_micros`; the refusal event records `disposition == "value_refusal"` and `refusal_detail` naming `signed_bundle_authenticode_binary` without leaking `"TELEM_SECRET_16!"`.
#[test]
fn call_emits_secret_free_span_duration_and_refusal_detail_telemetry() {
    // Arrange
    let state = Arc::new(Mutex::new(CaptureState::default()));
    let subscriber = CaptureSubscriber {
        next_id: AtomicU64::new(1),
        state: Arc::clone(&state),
    };
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                build_registered_artifact_verifier_member(
                    port,
                    RegisteredArtifactVerifierMemberOverrides::default(),
                ),
            )])),
        });
    let ok_params =
        build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides::default());
    let ok_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides::default());
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: b"TELEM_SECRET_16!".len(),
    };
    let err_params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let err_payload = build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                signed_bundle: Some(build_signed_artifact_bundle(
                    SignedArtifactBundleConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                        ),
                        view: None,
                    },
                )),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"TELEM_SECRET_16!".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let (ok_res, err_res) = tracing::subscriber::with_default(subscriber, || {
        let first = poll_send_future(call_artifact_verifier(&deps, ok_params, ok_payload));
        let second = poll_send_future(call_artifact_verifier(&deps, err_params, err_payload));
        (first, second)
    });

    // Assert
    assert!(ok_res.is_ok());
    assert!(err_res.is_err());
    let captured = state.lock().expect("telemetry capture mutex unpoisoned");
    assert_eq!(captured.spans.len(), 2);
    for (span_name, fields) in &captured.spans {
        assert_eq!(span_name, "artifact_verifier_call");
        assert_eq!(
            fields.strings.get("verifier").map(String::as_str),
            Some("sigstore")
        );
        assert_eq!(
            fields.strings.get("execution_scope").map(String::as_str),
            Some("stage_execution")
        );
        assert_eq!(
            fields.strings.get("correlation_id").map(String::len),
            Some(64)
        );
        assert_eq!(
            fields.strings.get("stage_identity_digest").map(String::len),
            Some(128)
        );
        assert!(fields.u64s.contains_key("issued_at_unix_millis"));
    }
    assert_eq!(captured.events.len(), 2);
    assert!(captured.events[0].u64s.contains_key("duration_micros"));
    assert_eq!(
        captured.events[0]
            .strings
            .get("attestation_form")
            .map(String::as_str),
        Some("verified_artifact_fresh_install_activation")
    );
    assert!(captured.events[1].u64s.contains_key("duration_micros"));
    assert_eq!(
        captured.events[1]
            .strings
            .get("disposition")
            .map(String::as_str),
        Some("value_refusal")
    );
    let detail_text = captured.events[1]
        .strings
        .get("refusal_detail")
        .expect("refusal_detail recorded on error event");
    assert!(detail_text.contains("signed_bundle_authenticode_binary"));
    for event in &captured.events {
        for value in event.strings.values() {
            assert!(!value.contains("TELEM_SECRET_16!"));
        }
    }
} // call_emits_secret_free_span_duration_and_refusal_detail_telemetry
