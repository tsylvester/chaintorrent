//! Coverage-guided `libfuzzer-sys` fuzz target for `identity_port::declaration` untrusted receipt decoders and closed identifier/form-descriptor boundary admissions (`IW-01`, `IW-03`, `PC-01`, `PC-02`, `S42`).

#![no_main]

use std::sync::Once;

use identity_port::declaration::{
    DidAnchorRecordConstructorParams, DidAnchorRecordFormDescriptor, DidAnchorRecordProduct,
    DidAnchorRecordReceiptParams, EscrowIdentityCommitmentConstructorParams,
    EscrowIdentityCommitmentFormDescriptor, EscrowIdentityCommitmentProduct,
    EscrowIdentityCommitmentReceiptParams, IdentityCapabilityLayer,
    IdentityDeclarationConformanceDepsOverrides, IdentityDeclarationConformanceParamsOverrides,
    IdentityDeclarationConformancePayloadOverrides, IdentityDeclarationDomain,
    IdentityDeclarationSetKind, IdentityEncodingVersion, IdentityFinalityMode, IdentityIdentifier,
    IdentityOperationKind, IdentityOutputProperty, IdentitySlotIdentifier, IdentitySlotRelation,
    PublisherAuthorityBindingConstructorParams, PublisherAuthorityBindingFormDescriptor,
    PublisherAuthorityBindingProduct, PublisherAuthorityBindingReceiptParams,
    arb_did_anchor_record_product, arb_escrow_identity_commitment_product,
    arb_malformed_did_anchor_record_product, arb_malformed_escrow_identity_commitment_product,
    arb_malformed_publisher_authority_binding_product, arb_publisher_authority_binding_product,
    build_identity_declaration_conformance_deps, build_identity_declaration_conformance_params,
    build_identity_declaration_conformance_payload, run_identity_declaration_conformance,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps = build_identity_declaration_conformance_deps(
            IdentityDeclarationConformanceDepsOverrides,
        );
        let params = build_identity_declaration_conformance_params(
            IdentityDeclarationConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            },
        );
        let payload = build_identity_declaration_conformance_payload(
            IdentityDeclarationConformancePayloadOverrides::default(),
        );
        assert!(run_identity_declaration_conformance(&deps, params, payload).is_ok());
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA7_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(cell) = seed.get_mut(slot) {
            *cell ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

macro_rules! check_closed_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
            }
        )*
    };
}

fn exercise_boundary_admissions(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                IdentityDeclarationDomain,
                IdentityDeclarationSetKind,
                IdentityEncodingVersion,
                IdentityIdentifier,
                IdentityOperationKind,
                IdentityCapabilityLayer,
                IdentitySlotIdentifier,
                IdentitySlotRelation,
                IdentityOutputProperty,
                IdentityFinalityMode,
                PublisherAuthorityBindingFormDescriptor,
                EscrowIdentityCommitmentFormDescriptor,
                DidAnchorRecordFormDescriptor,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                IdentityDeclarationDomain,
                IdentityDeclarationSetKind,
                IdentityEncodingVersion,
                IdentityIdentifier,
                IdentityOperationKind,
                IdentityCapabilityLayer,
                IdentitySlotIdentifier,
                IdentitySlotRelation,
                IdentityOutputProperty,
                IdentityFinalityMode,
                PublisherAuthorityBindingFormDescriptor,
                EscrowIdentityCommitmentFormDescriptor,
                DidAnchorRecordFormDescriptor,
            ]
        );
    }
}

fn exercise_seeded_receipt_decoders(data: &[u8]) {
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );

    if let Ok(tree) = arb_publisher_authority_binding_product().new_tree(&mut runner) {
        let product = tree.current();
        let form = product.form_descriptor();
        if let Ok(view) = product.decode_receipt(PublisherAuthorityBindingReceiptParams {
            accepted_form: form,
        }) {
            let reencoded = PublisherAuthorityBindingProduct::try_new(
                PublisherAuthorityBindingConstructorParams {
                    form_descriptor: form,
                    view,
                },
            );
            assert_eq!(reencoded, Ok(product));
        }
    }
    if let Ok(tree) = arb_malformed_publisher_authority_binding_product().new_tree(&mut runner) {
        let malformed = tree.current();
        let form = malformed.form_descriptor();
        assert!(
            malformed
                .decode_receipt(PublisherAuthorityBindingReceiptParams {
                    accepted_form: form,
                })
                .is_err()
        );
    }

    if let Ok(tree) = arb_escrow_identity_commitment_product().new_tree(&mut runner) {
        let product = tree.current();
        let form = product.form_descriptor();
        if let Ok(view) = product.decode_receipt(EscrowIdentityCommitmentReceiptParams {
            accepted_form: form,
        }) {
            let reencoded = EscrowIdentityCommitmentProduct::try_new(
                EscrowIdentityCommitmentConstructorParams {
                    form_descriptor: form,
                    view,
                },
            );
            assert_eq!(reencoded, Ok(product));
        }
    }
    if let Ok(tree) = arb_malformed_escrow_identity_commitment_product().new_tree(&mut runner) {
        let malformed = tree.current();
        let form = malformed.form_descriptor();
        assert!(
            malformed
                .decode_receipt(EscrowIdentityCommitmentReceiptParams {
                    accepted_form: form,
                })
                .is_err()
        );
    }

    if let Ok(tree) = arb_did_anchor_record_product().new_tree(&mut runner) {
        let product = tree.current();
        let form = product.form_descriptor();
        if let Ok(view) = product.decode_receipt(DidAnchorRecordReceiptParams {
            accepted_form: form,
        }) {
            let reencoded = DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
                form_descriptor: form,
                view,
            });
            assert_eq!(reencoded, Ok(product));
        }
    }
    if let Ok(tree) = arb_malformed_did_anchor_record_product().new_tree(&mut runner) {
        let malformed = tree.current();
        let form = malformed.form_descriptor();
        assert!(
            malformed
                .decode_receipt(DidAnchorRecordReceiptParams {
                    accepted_form: form,
                })
                .is_err()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    exercise_boundary_admissions(data);
    exercise_seeded_receipt_decoders(data);
});
