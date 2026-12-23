//! Shared test helpers, secret-free telemetry assertion utilities, and constructor / accessor / `Debug` tests for [`super`] (`CR-03@v2`).

#![allow(clippy::expect_used)]

use std::fmt::Write;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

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
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
    EntropySubstituteInitialState, build_entropy_port_substitute,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureVerificationFormDescriptor, VerifyingKeyFormDescriptor,
};
use telemetry_capture::capture::CapturedTelemetry;

use crate::declaration::{
    ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES, ML_DSA_87_INNER_ENTROPY_IDENTIFIER,
};
use crate::error::{MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, build_ml_dsa_87_error};
use crate::settings::{
    ML_DSA_87_MEMBER_IDENTIFIER, MlDsa87SettingsParamsOverrides, build_ml_dsa_87_settings,
};

use super::{
    ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL, ML_DSA_87_SIGN_SPAN_NAME, ML_DSA_87_VERIFY_SPAN_NAME,
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParamsOverrides,
    MlDsa87SignatureConcreteDepsOverrides, build_ml_dsa_87_signature_concrete,
    build_ml_dsa_87_signature_concrete_constructor_params, build_ml_dsa_87_signature_concrete_deps,
};

pub(super) const CONCRETE_TELEMETRY_TARGET: &str = "concrete_signature_ml_dsa_87::concrete";

pub(super) fn build_observed_concrete(
    seed: Option<u64>,
) -> (Arc<EntropyPortSubstitute>, MlDsa87SignatureConcrete) {
    let substitute_overrides = match seed {
        Some(seed_val) => EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_entropy_declaration(
                EntropyDeclarationConstructorParamsOverrides {
                    min_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                    max_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                    ..EntropyDeclarationConstructorParamsOverrides::default()
                },
            )),
            handle_scope: None,
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: seed_val }),
        },
        None => EntropyPortSubstituteConstructorParamsOverrides::default(),
    };
    let substitute = Arc::new(build_entropy_port_substitute(substitute_overrides));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
    (substitute, concrete)
}

pub(super) fn poll_immediate<F: Future>(future: Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match future.poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-process concrete future resolved to Poll::Pending"),
    }
}

pub(super) fn encode_hex_pair(bytes: &[u8]) -> (String, String) {
    let mut lower = String::with_capacity(bytes.len().saturating_mul(2));
    let mut upper = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(lower, "{byte:02x}");
        let _ = write!(upper, "{byte:02X}");
    }
    (lower, upper)
}

pub(super) fn assert_telemetry_secret_and_vendor_free(
    captured: &CapturedTelemetry,
    forbidden_substrings: &[&str],
) {
    const VENDOR_NAMES: [&str; 3] = ["fips204", "tiny-keccak", "tiny_keccak"];
    for span in &captured.spans {
        for forbidden in VENDOR_NAMES
            .iter()
            .copied()
            .chain(forbidden_substrings.iter().copied())
        {
            assert!(
                !span.name.contains(forbidden) && !span.target.contains(forbidden),
                "span metadata leaked `{forbidden}`"
            );
            for (k, v) in &span.fields {
                assert!(
                    !k.contains(forbidden) && !v.contains(forbidden),
                    "span field `{k}={v}` leaked `{forbidden}`"
                );
            }
        }
    }
    for event in &captured.events {
        for forbidden in VENDOR_NAMES
            .iter()
            .copied()
            .chain(forbidden_substrings.iter().copied())
        {
            assert!(
                !event.target.contains(forbidden),
                "event target leaked `{forbidden}`"
            );
            for (k, v) in &event.fields {
                assert!(
                    !k.contains(forbidden) && !v.contains(forbidden),
                    "event field `{k}={v}` leaked `{forbidden}`"
                );
            }
        }
    }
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

/// Covers: CR-03@v2, BRANCH-CONCRETE-TRY-NEW-ENTROPY-ACCEPTANCE-REFUSED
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

/// Covers: CR-03@v2, BRANCH-CONCRETE-TRY-NEW-VALID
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

/// Covers: CR-03@v2, BRANCH-CONCRETE-ACCESSORS-AND-SECRET-FREE-DEBUG
/// Contract: metadata accessors project sealed declaration, family_declaration, settings, scoped_entropy_declaration, and member_identifier, while Debug on deps and concrete renders sorted registered EntropyIdentifier keys without requiring Debug on dyn IEntropyPort or leaking secrets or vendor names.
/// Arrange: an OpaqueNonDebugEntropyPort carrying a private marker registered under EntropyIdentifier::Os inside MlDsa87SignatureConcreteDeps and sealed into MlDsa87SignatureConcrete, alongside a default build_ml_dsa_87_signature_concrete instance.
/// Act: evaluate all five accessors and format both MlDsa87SignatureConcreteDeps and MlDsa87SignatureConcrete via std::fmt::Debug.
/// Assert: all five accessors and default_built return sealed MlDsa87 metadata and emitted forms with 32..=32 entropy bounds and zero address derivation or key recovery, and Debug text includes MlDsa87SignatureConcreteDeps, MlDsa87SignatureConcrete, Os, and MlDsa87 while omitting private_marker, "fips204", "tiny-keccak", and "tiny_keccak".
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
    assert!(!deps_debug.contains("tiny-keccak"));
    assert!(!deps_debug.contains("tiny_keccak"));
    assert!(concrete_debug.contains("MlDsa87SignatureConcrete"));
    assert!(concrete_debug.contains("MlDsa87"));
    assert!(concrete_debug.contains("Os"));
    assert!(!concrete_debug.contains("OPAQUE_INTERNAL_SECRET_NEVER_LOGGED"));
    assert!(!concrete_debug.contains("fips204"));
    assert!(!concrete_debug.contains("tiny-keccak"));
    assert!(!concrete_debug.contains("tiny_keccak"));
} // accessors_and_debug_render_sealed_metadata_without_leaking_secrets_or_vendor_types
