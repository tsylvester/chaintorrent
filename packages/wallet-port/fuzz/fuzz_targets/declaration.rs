//! Coverage-guided `libfuzzer-sys` fuzz target for `wallet_port::declaration` untrusted intakes (`IW-07`, `BS32`).

#![no_main]

use std::sync::Once;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use wallet_port::declaration::{
    Caip10AccountId, MalformedWalletSessionBindingParamsOverrides,
    MalformedWalletSigningRequestParamsOverrides, UntrustedWalletSessionDecodeParams,
    UntrustedWalletSigningRequestDecodeParams, WalletCallBoundsConstructorParamsOverrides,
    WalletCrashRepetition, WalletCrossSlotRelation, WalletCustodyIsolationPosture,
    WalletDeclarationConformanceDepsOverrides, WalletDeclarationConformanceParamsOverrides,
    WalletDeclarationConformancePayloadOverrides, WalletDeclarationDomain, WalletEffectPosture,
    WalletEncodingVersion, WalletIdentifier, WalletInheritedProperty, WalletInnerFamilyKind,
    WalletInputSlot, WalletOperationKind, WalletOutputSlot, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletRequiredDeclarationSet, WalletSessionAuthPolicy,
    WalletSessionBinding, WalletSessionBindingReceiptParams, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequest, WalletSigningRequestFormDescriptor,
    WalletSigningRequestReceiptParams, arb_malformed_caip10_account_text,
    arb_malformed_wallet_session_binding, arb_malformed_wallet_signing_request,
    build_malformed_wallet_session_binding, build_malformed_wallet_signing_request,
    build_wallet_call_bounds, build_wallet_declaration_conformance_deps,
    build_wallet_declaration_conformance_params, build_wallet_declaration_conformance_payload,
    run_wallet_declaration_conformance,
};

static REGRESSION_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        let deps =
            build_wallet_declaration_conformance_deps(WalletDeclarationConformanceDepsOverrides);
        let params = build_wallet_declaration_conformance_params(
            WalletDeclarationConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            },
        );
        let payload = build_wallet_declaration_conformance_payload(
            WalletDeclarationConformancePayloadOverrides::default(),
        );
        assert!(run_wallet_declaration_conformance(&deps, params, payload).is_ok());
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn exercise_closed_admissions(name: &str, code: u8) {
    let _ = WalletDeclarationDomain::try_from_name(name);
    let _ = WalletDeclarationDomain::try_from_wire_code(code);
    let _ = WalletEncodingVersion::try_from_name(name);
    let _ = WalletEncodingVersion::try_from_wire_code(code);
    let _ = WalletIdentifier::try_from_name(name);
    let _ = WalletIdentifier::try_from_wire_code(code);
    let _ = WalletSigningProtocol::try_from_name(name);
    let _ = WalletSigningProtocol::try_from_wire_code(code);
    let _ = WalletOperationKind::try_from_name(name);
    let _ = WalletOperationKind::try_from_wire_code(code);
    let _ = WalletCustodyIsolationPosture::try_from_name(name);
    let _ = WalletCustodyIsolationPosture::try_from_wire_code(code);
    let _ = WalletPqAnchorRequirement::try_from_name(name);
    let _ = WalletPqAnchorRequirement::try_from_wire_code(code);
    let _ = WalletPresenceTicketPolicy::try_from_name(name);
    let _ = WalletPresenceTicketPolicy::try_from_wire_code(code);
    let _ = WalletSessionAuthPolicy::try_from_name(name);
    let _ = WalletSessionAuthPolicy::try_from_wire_code(code);
    let _ = WalletInputSlot::try_from_name(name);
    let _ = WalletInputSlot::try_from_wire_code(code);
    let _ = WalletOutputSlot::try_from_name(name);
    let _ = WalletOutputSlot::try_from_wire_code(code);
    let _ = WalletInheritedProperty::try_from_name(name);
    let _ = WalletInheritedProperty::try_from_wire_code(code);
    let _ = WalletRequiredDeclarationSet::try_from_name(name);
    let _ = WalletRequiredDeclarationSet::try_from_wire_code(code);
    let _ = WalletCrossSlotRelation::try_from_name(name);
    let _ = WalletCrossSlotRelation::try_from_wire_code(code);
    let _ = WalletInnerFamilyKind::try_from_name(name);
    let _ = WalletInnerFamilyKind::try_from_wire_code(code);
    let _ = WalletEffectPosture::try_from_name(name);
    let _ = WalletEffectPosture::try_from_wire_code(code);
    let _ = WalletCrashRepetition::try_from_name(name);
    let _ = WalletCrashRepetition::try_from_wire_code(code);
    let _ = WalletSessionFormDescriptor::try_from_name(name);
    let _ = WalletSessionFormDescriptor::try_from_wire_code(code);
    let _ = WalletSigningRequestFormDescriptor::try_from_name(name);
    let _ = WalletSigningRequestFormDescriptor::try_from_wire_code(code);
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();

    let wire_code = data.first().copied().unwrap_or(0);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Caip10AccountId::try_from_caip10_text(text);
        exercise_closed_admissions(text, wire_code);
    } else {
        exercise_closed_admissions("", wire_code);
    }

    let bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides::default());
    let _ = bounds.admit_raw_rpc_response_bytes(data);

    let posture = WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets;
    let secret_forms = [
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    ];
    let selected_secret = secret_forms
        .get(
            usize::from(wire_code)
                .checked_rem(secret_forms.len())
                .unwrap_or(0),
        )
        .copied()
        .unwrap_or(secret_forms[0]);
    let _ = posture.verify_secret_isolation(selected_secret);

    for form in WalletSessionFormDescriptor::ALL {
        let _ = WalletSessionBinding::decode_untrusted_bytes(UntrustedWalletSessionDecodeParams {
            expected_form: form,
            raw_bytes: data,
        });
        let wrapped =
            build_malformed_wallet_session_binding(MalformedWalletSessionBindingParamsOverrides {
                form_descriptor: Some(form),
                raw_bytes: Some(data.to_vec()),
            });
        let _ = wrapped.decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: form,
        });
    }

    for form in WalletSigningRequestFormDescriptor::ALL {
        let _ = WalletSigningRequest::decode_untrusted_bytes(
            UntrustedWalletSigningRequestDecodeParams {
                expected_form: form,
                raw_bytes: data,
            },
        );
        let wrapped =
            build_malformed_wallet_signing_request(MalformedWalletSigningRequestParamsOverrides {
                form_descriptor: Some(form),
                raw_bytes: Some(data.to_vec()),
            });
        let _ = wrapped.decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: form,
        });
    }

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &derive_seed_32(data)),
    );
    if let Ok(tree) = arb_malformed_caip10_account_text().new_tree(&mut runner) {
        assert!(Caip10AccountId::try_from_caip10_text(&tree.current()).is_err());
    }
    if let Ok(tree) = arb_malformed_wallet_session_binding().new_tree(&mut runner) {
        let sample = tree.current();
        assert!(
            sample
                .decode_receipt(WalletSessionBindingReceiptParams {
                    accepted_form: sample.form_descriptor(),
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_wallet_signing_request().new_tree(&mut runner) {
        let sample = tree.current();
        assert!(
            sample
                .decode_receipt(WalletSigningRequestReceiptParams {
                    accepted_form: sample.form_descriptor(),
                })
                .is_err()
        );
    }
});
