//! Unit tests for closed bounded form descriptors (`SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`), validated `EvmAbiCodec` `FieldFrameSchema` projections, and typed-view nonce and verifier projections (`BS32@v3`, `LC-13@v2`, `PC-03@v2`, `X33@v2`, `XA-01@v3`).

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, FieldDescriptor, build_byte_length_bounds,
};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};

use super::{
    BaseDualSignedClaimVoucherViewOverrides, Caip2ChainNamespace, ClaimVoucherFormDescriptor,
    ClaimVoucherView, EvmSignedIntentViewOverrides, IntentAndVoucherDomain,
    IntentAndVoucherFormsError, IntentNonceConstructorParamsOverrides,
    MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_CLASSICAL_SIGNATURE_BYTES, MAX_EVM_SIGNED_INTENT_ABI_BYTES,
    MAX_EVM_SIGNED_INTENT_ENCODED_BYTES, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MAX_PQ_SIGNED_INTENT_ABI_BYTES, MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, MAX_SIGNATURE_BYTES,
    MIN_CLASSICAL_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, MIN_SIGNATURE_BYTES,
    PQ_CLAIM_VOUCHER_ABI_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES, PqClaimVoucherViewOverrides,
    PqSignedIntentViewOverrides, SignedIntentFormDescriptor, SignedIntentView,
    VoucherNonceConstructorParamsOverrides, build_base_dual_signed_claim_voucher_view,
    build_evm_signed_intent_view, build_intent_nonce, build_pq_claim_voucher_view,
    build_pq_signed_intent_view, build_voucher_nonce,
};

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, X33@v2, XA-01@v3, BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTION@v2, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: SignedIntentFormDescriptor and ClaimVoucherFormDescriptor expose exact spellings, wire codes, principal_form and caip2_namespace projections, boundary admissions, validated FieldFrameSchemas bounded by inner *_ABI_BYTES ceilings alongside 1-byte-prefixed *_ENCODED_BYTES ceilings, and view nonce/verifier projections.
/// Arrange: ALL variants of SignedIntentFormDescriptor and ClaimVoucherFormDescriptor plus built SignedIntentView (counters 17 and 29) and ClaimVoucherView (nonces 19 and 31, verifier_key_ids 0xA1 and 0xB2) variants.
/// Act: inspect name, wire_code, principal_form, try_from_name, try_from_wire_code, schema, and view projections (form_descriptor, intent_nonce, voucher_nonce, verifier_key_id).
/// Assert: descriptors match exact (name, wire_code) pairs, round-trip known spellings/codes, refuse unknowns with domain-tagged errors, project EvmBytes20 vs ProtocolBytes64, emit exact 12/11/18/14-field schemas with declared byte ceilings and dynamic bounds, and project exact overridden view nonces and whole 64-byte verifier key IDs.
#[test]
fn form_descriptors_and_views_project_principals_nonces_admissions_and_exact_evm_abi_schemas() {
    // Arrange
    let evm_intent_view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(17),
            })),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let pq_intent_view = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(29),
            })),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let dual_voucher_view = ClaimVoucherView::BaseDualSigned(
        build_base_dual_signed_claim_voucher_view(BaseDualSignedClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(19),
                },
            )),
            verifier_key_id: Some([0xA1_u8; BYTES64_IDENTIFIER_BYTES]),
            ..BaseDualSignedClaimVoucherViewOverrides::default()
        }),
    );
    let pq_voucher_view =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(31),
                },
            )),
            verifier_key_id: Some([0xB2_u8; BYTES64_IDENTIFIER_BYTES]),
            ..PqClaimVoucherViewOverrides::default()
        }));

    // Act
    let intent_pairs = SignedIntentFormDescriptor::ALL.map(|f| (f.name(), f.wire_code()));
    let voucher_pairs = ClaimVoucherFormDescriptor::ALL.map(|f| (f.name(), f.wire_code()));
    let evm_schema = SignedIntentFormDescriptor::EvmEip712
        .schema()
        .expect("evm intent schema");
    let pq_intent_schema = SignedIntentFormDescriptor::PqNativeMlDsa87
        .schema()
        .expect("pq intent schema");
    let dual_schema = ClaimVoucherFormDescriptor::BaseDualSigned
        .schema()
        .expect("dual voucher schema");
    let pq_voucher_schema = ClaimVoucherFormDescriptor::PqPureMlDsa87
        .schema()
        .expect("pq voucher schema");

    // Assert
    assert_eq!(
        intent_pairs,
        [
            ("signed_intent_evm_eip712", 1_u8),
            ("signed_intent_pq_native_ml_dsa_87", 2_u8),
        ]
    );
    assert_eq!(
        voucher_pairs,
        [
            ("claim_voucher_base_dual_signed", 1_u8),
            ("claim_voucher_pq_pure_ml_dsa_87", 2_u8),
        ]
    );
    assert_eq!(
        SignedIntentFormDescriptor::EvmEip712.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        SignedIntentFormDescriptor::PqNativeMlDsa87.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::BaseDualSigned.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::PqPureMlDsa87.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    for form in SignedIntentFormDescriptor::ALL {
        assert_eq!(SignedIntentFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            SignedIntentFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    for form in ClaimVoucherFormDescriptor::ALL {
        assert_eq!(ClaimVoucherFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            ClaimVoucherFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    assert_eq!(
        SignedIntentFormDescriptor::try_from_name("bogus"),
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::SignedIntentForm,
            unrecognized_name: String::from("bogus"),
        })
    );
    assert_eq!(
        SignedIntentFormDescriptor::try_from_wire_code(9),
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::SignedIntentForm,
            wire_code: 9,
        })
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::try_from_name("bogus"),
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::ClaimVoucherForm,
            unrecognized_name: String::from("bogus"),
        })
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::try_from_wire_code(0),
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::ClaimVoucherForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        SignedIntentFormDescriptor::EvmEip712.caip2_namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(
        SignedIntentFormDescriptor::PqNativeMlDsa87.caip2_namespace(),
        Caip2ChainNamespace::ChainPq
    );
    assert_eq!(evm_schema.field_count(), 12);
    assert_eq!(
        evm_schema.max_encoded_bytes(),
        MAX_EVM_SIGNED_INTENT_ABI_BYTES
    );
    assert_eq!(MAX_EVM_SIGNED_INTENT_ENCODED_BYTES, 1_578_081);
    assert_eq!(
        evm_schema.descriptors()[8],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_INTENT_CALL_PAYLOAD_BYTES),
            max_bytes: Some(MAX_INTENT_CALL_PAYLOAD_BYTES),
        }))
    );
    assert_eq!(
        evm_schema.descriptors()[11],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_SIGNATURE_BYTES),
            max_bytes: Some(MAX_SIGNATURE_BYTES),
        }))
    );
    assert_eq!(pq_intent_schema.field_count(), 11);
    assert_eq!(
        pq_intent_schema.max_encoded_bytes(),
        MAX_PQ_SIGNED_INTENT_ABI_BYTES
    );
    assert_eq!(MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, 1_578_049);
    assert_eq!(dual_schema.field_count(), 18);
    assert_eq!(
        dual_schema.max_encoded_bytes(),
        MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES
    );
    assert_eq!(MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES, 5_633);
    assert_eq!(
        dual_schema.descriptors()[17],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_CLASSICAL_SIGNATURE_BYTES),
            max_bytes: Some(MAX_CLASSICAL_SIGNATURE_BYTES),
        }))
    );
    assert_eq!(pq_voucher_schema.field_count(), 14);
    assert_eq!(
        pq_voucher_schema.max_encoded_bytes(),
        PQ_CLAIM_VOUCHER_ABI_BYTES
    );
    assert_eq!(PQ_CLAIM_VOUCHER_ENCODED_BYTES, 5_345);
    assert_eq!(
        SignedIntentView::form_descriptor(&evm_intent_view),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        SignedIntentView::form_descriptor(&pq_intent_view),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(evm_intent_view.intent_nonce().counter(), 17);
    assert_eq!(pq_intent_view.intent_nonce().counter(), 29);
    assert_eq!(
        ClaimVoucherView::form_descriptor(&dual_voucher_view),
        ClaimVoucherFormDescriptor::BaseDualSigned
    );
    assert_eq!(
        ClaimVoucherView::form_descriptor(&pq_voucher_view),
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
    assert_eq!(dual_voucher_view.voucher_nonce().nonce(), 19);
    assert_eq!(pq_voucher_view.voucher_nonce().nonce(), 31);
    assert_eq!(
        dual_voucher_view.verifier_key_id(),
        [0xA1_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(
        pq_voucher_view.verifier_key_id(),
        [0xB2_u8; BYTES64_IDENTIFIER_BYTES]
    );
} // form_descriptors_and_views_project_principals_nonces_admissions_and_exact_evm_abi_schemas
