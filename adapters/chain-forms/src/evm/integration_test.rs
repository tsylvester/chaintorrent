use super::interface::{
    EvmChainIdentifierForm, EvmEntitlementForm, EvmIdentityForm, EvmIntervalForm,
    EvmKeyIdentifierForm, EvmSignedIntentForm,
};
use super::mock::{
    EvmChainIdentifierFormConstructorParamsOverrides, EvmEntitlementFormConstructorParamsOverrides,
    EvmFormsBuildingConsumer, EvmIdentityFormConstructorParamsOverrides,
    EvmIntervalFormConstructorParamsOverrides, IntentCallOverrides, IntentFieldOverrides,
    SignedIntentInputsOverrides, build_derive_key_identifier_params,
    build_evm_chain_identifier_form, build_evm_entitlement_form, build_evm_forms,
    build_evm_identity_form, build_evm_interval_form, build_intent_call, build_intent_field,
    build_signed_intent_inputs, build_signed_intent_params, build_signed_intent_payload,
};
use crate::factory::provides::{DeriveKeyIdentifierPayload, IChainForms, IIdentityForm};
use encoding::{
    CanonicalFieldValue, CreateEncodingDepsOverrides, CreateEncodingParams,
    CreateEncodingParamsOverrides, ENCODING_CONCRETES, EncodingConcreteOverrides,
    EncodingIdentifier, ICanonicalField, LookupEncodingDeclarationParamsOverrides,
    build_create_encoding_deps, build_create_encoding_params, build_create_encoding_payload,
    build_encoding_concrete, build_from_field_params, build_lookup_encoding_declaration_deps,
    build_lookup_encoding_declaration_params, build_lookup_encoding_declaration_payload,
    build_to_field_params, create_encoding, lookup_encoding_declaration,
};
use sha3::{Digest, Keccak256};
use signature::{SIGNATURE_SCHEME_IDENTIFIERS, SignatureSchemeIdentifier};

fn keccak256(pieces: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    for piece in pieces {
        hasher.update(piece);
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finalize());
    digest
}

fn left_padded_word(bytes: &[u8]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(bytes);
    word
}

fn right_padded_word(bytes: &[u8]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[..bytes.len()].copy_from_slice(bytes);
    word
}

/// Contract: the own entry `evm_identity_form_survives_its_field_round_trip`:
///   `EvmIdentityForm::to_field` over a form, then `EvmIdentityForm::from_field`
///   over the field it returns → `Ok(FromFieldSuccessReturn { value })` with
///   `value` equal to the original form.
/// Arrange: `build_evm_identity_form` overriding `bytes` with the ascending
///   literal, and `build_to_field_params` and `build_from_field_params` at
///   their defaults; a rebuild from the builder default, from truncated bytes,
///   or from reordered bytes fails.
/// Act:     `EvmIdentityForm::from_field(params, field)` over the `field` of
///   the `Ok` arm `EvmIdentityForm::to_field(params, &form)` returns.
/// Assert:  the `value` of the `Ok` arm `from_field` returns equals the
///   original form by `assert_eq!`.
/// Boundary: the crate-internal calls `to_field` and `from_field`; the chain
///   of real functions `to_field`, `from_field`, and `try_new`.
/// Mocked:  none; the params come from `encoding`'s official builders and the
///   form from this module's builder, so the test proves the real chain.
#[test]
fn evm_identity_form_survives_its_field_round_trip() {
    // Arrange
    let form = build_evm_identity_form(EvmIdentityFormConstructorParamsOverrides {
        bytes: Some([
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
        ]),
    });

    // Act
    let Ok(field) = EvmIdentityForm::to_field(build_to_field_params(Default::default()), &form);
    let result =
        EvmIdentityForm::from_field(build_from_field_params(Default::default()), field.field);

    // Assert
    assert_eq!(result.map(|success| success.value), Ok(form));
}
// evm_identity_form_survives_its_field_round_trip

/// Contract: the own entry `evm_entitlement_form_survives_its_field_round_trip`:
///   `EvmEntitlementForm::to_field` over a form, then
///   `EvmEntitlementForm::from_field` over the field it returns →
///   `Ok(FromFieldSuccessReturn { value })` with `value` equal to the original
///   form.
/// Arrange: `build_evm_entitlement_form` overriding `bytes` with the ascending
///   literal, and `build_to_field_params` and `build_from_field_params` at
///   their defaults; a rebuild from the builder default, from truncated bytes,
///   or from reordered bytes fails.
/// Act:     `EvmEntitlementForm::from_field(params, field)` over the `field`
///   of the `Ok` arm `EvmEntitlementForm::to_field(params, &form)` returns.
/// Assert:  the `value` of the `Ok` arm `from_field` returns equals the
///   original form by `assert_eq!`.
/// Boundary: the crate-internal calls `to_field` and `from_field`; the chain
///   of real functions `to_field`, `from_field`, and `try_new`.
/// Mocked:  none; the params come from `encoding`'s official builders and the
///   form from this module's builder, so the test proves the real chain.
#[test]
fn evm_entitlement_form_survives_its_field_round_trip() {
    // Arrange
    let form = build_evm_entitlement_form(EvmEntitlementFormConstructorParamsOverrides {
        bytes: Some([
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ]),
    });

    // Act
    let Ok(field) = EvmEntitlementForm::to_field(build_to_field_params(Default::default()), &form);
    let result =
        EvmEntitlementForm::from_field(build_from_field_params(Default::default()), field.field);

    // Assert
    assert_eq!(result.map(|success| success.value), Ok(form));
}
// evm_entitlement_form_survives_its_field_round_trip

/// Contract: the own entry `evm_interval_form_survives_its_field_round_trip`:
///   `EvmIntervalForm::to_field` over a form, then
///   `EvmIntervalForm::from_field` over the field it returns →
///   `Ok(FromFieldSuccessReturn { value })` with `value` equal to the original
///   form.
/// Arrange: `build_evm_interval_form` overriding `value` with
///   `0x0102_0304_0506_0708`, and `build_to_field_params` and
///   `build_from_field_params` at their defaults; a rebuild from the builder
///   default or from a value narrowed to 32 bits fails.
/// Act:     `EvmIntervalForm::from_field(params, field)` over the `field` of
///   the `Ok` arm `EvmIntervalForm::to_field(params, &form)` returns.
/// Assert:  the `value` of the `Ok` arm `from_field` returns equals the
///   original form by `assert_eq!`.
/// Boundary: the crate-internal calls `to_field` and `from_field`; the chain
///   of real functions `to_field`, `from_field`, and `try_new`.
/// Mocked:  none; the params come from `encoding`'s official builders and the
///   form from this module's builder, so the test proves the real chain.
#[test]
fn evm_interval_form_survives_its_field_round_trip() {
    // Arrange
    let form = build_evm_interval_form(EvmIntervalFormConstructorParamsOverrides {
        value: Some(0x0102_0304_0506_0708),
    });

    // Act
    let Ok(field) = EvmIntervalForm::to_field(build_to_field_params(Default::default()), &form);
    let result =
        EvmIntervalForm::from_field(build_from_field_params(Default::default()), field.field);

    // Assert
    assert_eq!(result.map(|success| success.value), Ok(form));
}
// evm_interval_form_survives_its_field_round_trip

/// Contract: the own entry `evm_chain_identifier_form_survives_its_field_round_trip`:
///   `EvmChainIdentifierForm::to_field` over a form, then
///   `EvmChainIdentifierForm::from_field` over the field it returns →
///   `Ok(FromFieldSuccessReturn { value })` with `value` equal to the original
///   form.
/// Arrange: `build_evm_chain_identifier_form` overriding `bytes` with the
///   ascending literal, and `build_to_field_params` and
///   `build_from_field_params` at their defaults; a rebuild from the builder
///   default, from truncated bytes, or from reordered bytes fails.
/// Act:     `EvmChainIdentifierForm::from_field(params, field)` over the
///   `field` of the `Ok` arm `EvmChainIdentifierForm::to_field(params, &form)`
///   returns.
/// Assert:  the `value` of the `Ok` arm `from_field` returns equals the
///   original form by `assert_eq!`.
/// Boundary: the crate-internal calls `to_field` and `from_field`; the chain
///   of real functions `to_field`, `from_field`, and `try_new`.
/// Mocked:  none; the params come from `encoding`'s official builders and the
///   form from this module's builder, so the test proves the real chain.
#[test]
fn evm_chain_identifier_form_survives_its_field_round_trip() {
    // Arrange
    let form = build_evm_chain_identifier_form(EvmChainIdentifierFormConstructorParamsOverrides {
        bytes: Some([
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ]),
    });

    // Act
    let Ok(field) =
        EvmChainIdentifierForm::to_field(build_to_field_params(Default::default()), &form);
    let result = EvmChainIdentifierForm::from_field(
        build_from_field_params(Default::default()),
        field.field,
    );

    // Assert
    assert_eq!(result.map(|success| success.value), Ok(form));
}
// evm_chain_identifier_form_survives_its_field_round_trip

/// Contract: the own entry `evm_key_identifier_derived_through_the_identity_form_survives_its_field_round_trip`:
///   `EvmIdentityForm::derive_key_identifier` over a scheme and a key, then
///   `EvmKeyIdentifierForm::to_field` over the result and
///   `EvmKeyIdentifierForm::from_field` over the field →
///   `Ok(FromFieldSuccessReturn { value })` with `value` equal to the derived
///   key identifier, and the field equal to `CanonicalFieldValue::FixedBytes32`
///   of the Keccak-256 digest of the declared tag, the scheme byte, and the
///   key.
/// Arrange: the scheme the real member `SignatureSchemeIdentifier::Ed25519`
///   of `SIGNATURE_SCHEME_IDENTIFIERS`, the key the thirty-three ascending
///   bytes, the expected digest assembled in the block with `Keccak256` from
///   the literal tag, `SignatureSchemeIdentifier::Ed25519.wire_code()`, and
///   the key, and `build_to_field_params` and `build_from_field_params` at
///   their defaults; a derivation that ignores the scheme or the key, or a
///   rebuild from a default, fails.
/// Act:     `EvmKeyIdentifierForm::from_field(params, field)` over the `field`
///   of the `Ok` arm `EvmKeyIdentifierForm::to_field(params, &key_identifier)`
///   returns for the `key_identifier` of the `Ok` arm `derive_key_identifier`
///   returns.
/// Assert:  the `value` of the `Ok` arm equals the derived key identifier, and
///   the field equals `CanonicalFieldValue::FixedBytes32` carrying the
///   expected digest, by `assert_eq!`.
/// Boundary: the crate-internal calls `derive_key_identifier`, `to_field`, and
///   `from_field`; the chain of real functions `derive_key_identifier`, the
///   key-identifier form's `try_new`, `to_field`, and `from_field`.
/// Mocked:  none; the params come from `encoding`'s official builders and the
///   scheme is the real member `SignatureSchemeIdentifier::Ed25519`.
#[test]
fn evm_key_identifier_derived_through_the_identity_form_survives_its_field_round_trip() {
    // Arrange
    assert!(SIGNATURE_SCHEME_IDENTIFIERS.contains(&SignatureSchemeIdentifier::Ed25519));
    let scheme = SignatureSchemeIdentifier::Ed25519;
    let key = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20, 0x21,
    ];
    let expected = keccak256(&[
        b"chaintorrent/evm/key-identifier/v1",
        &[SignatureSchemeIdentifier::Ed25519.wire_code()],
        &key,
    ]);

    // Act
    let Ok(derived) = EvmIdentityForm::derive_key_identifier(
        build_derive_key_identifier_params(Default::default()),
        DeriveKeyIdentifierPayload { scheme, key: &key },
    );
    let Ok(field) = EvmKeyIdentifierForm::to_field(
        build_to_field_params(Default::default()),
        &derived.key_identifier,
    );

    // Assert
    assert_eq!(field.field, CanonicalFieldValue::FixedBytes32(expected));
    let result =
        EvmKeyIdentifierForm::from_field(build_from_field_params(Default::default()), field.field);
    assert_eq!(
        result.map(|success| success.value),
        Ok(derived.key_identifier)
    );
}
// evm_key_identifier_derived_through_the_identity_form_survives_its_field_round_trip

/// Contract: the own entry `evm_signed_intent_survives_its_field_round_trip`:
///   `EvmForms::signed_intent` over the builder's inputs, then
///   `EvmSignedIntentForm::to_field` over the intent and
///   `EvmSignedIntentForm::from_field` over the field →
///   `Ok(FromFieldSuccessReturn { value })` with `value` equal to the intent.
/// Arrange: forms from `build_evm_forms`; inputs from
///   `build_signed_intent_inputs` overriding `chain`, `contract`, `identity`,
///   `nonce`, `expiry`, and `call` with values that differ from the defaults;
///   `build_to_field_params` and `build_from_field_params` at their defaults;
///   a digest not built from the inputs, or a rebuild from a default, fails.
/// Act:     `EvmSignedIntentForm::from_field(params, field)` over the `field`
///   of the `Ok` arm `EvmSignedIntentForm::to_field(params, &signed_intent)`
///   returns for the `signed_intent` of the `Ok` arm `signed_intent` returns.
/// Assert:  the `value` of the `Ok` arm equals the intent by `assert_eq!`.
/// Boundary: the crate-internal calls `signed_intent`, `to_field`, and
///   `from_field`; the chain of real functions `signed_intent`, the
///   signed-intent form's `try_new`, `to_field`, and `from_field`.
/// Mocked:  the encoding family's mock concrete under the default selection
///   stands for no real concrete; nothing else.
#[test]
fn evm_signed_intent_survives_its_field_round_trip() {
    // Arrange
    let forms = build_evm_forms(Default::default());
    let inputs = build_signed_intent_inputs(SignedIntentInputsOverrides {
        chain: Some(build_evm_chain_identifier_form(
            EvmChainIdentifierFormConstructorParamsOverrides {
                bytes: Some([
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                    0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A,
                    0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
                ]),
            },
        )),
        contract: Some(build_evm_identity_form(
            EvmIdentityFormConstructorParamsOverrides {
                bytes: Some([
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                    0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
                ]),
            },
        )),
        identity: Some(build_evm_identity_form(
            EvmIdentityFormConstructorParamsOverrides {
                bytes: Some([
                    0x14, 0x13, 0x12, 0x11, 0x10, 0x0F, 0x0E, 0x0D, 0x0C, 0x0B, 0x0A, 0x09, 0x08,
                    0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
                ]),
            },
        )),
        nonce: Some(CanonicalFieldValue::Unsigned64(0x0102_0304_0506_0708)),
        expiry: Some(CanonicalFieldValue::Unsigned64(0x1112_1314_1516_1718)),
        call: Some(build_intent_call(IntentCallOverrides {
            operation: Some("release".to_string()),
            fields: Some(vec![build_intent_field(IntentFieldOverrides {
                name: Some("total".to_string()),
                value: Some(CanonicalFieldValue::Unsigned256([
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                    0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A,
                    0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
                ])),
            })]),
        })),
    });
    let result = forms.signed_intent(
        build_signed_intent_params(Default::default()),
        build_signed_intent_payload(&inputs),
    );
    assert!(result.is_ok(), "signed_intent refused the admitted inputs");
    let Ok(signed_intent) = result else { return };

    // Act
    let Ok(field) = EvmSignedIntentForm::to_field(
        build_to_field_params(Default::default()),
        &signed_intent.signed_intent,
    );
    let result =
        EvmSignedIntentForm::from_field(build_from_field_params(Default::default()), field.field);

    // Assert
    assert_eq!(
        result.map(|success| success.value),
        Ok(signed_intent.signed_intent)
    );
}
// evm_signed_intent_survives_its_field_round_trip

fn expected_signed_intent_digest() -> [u8; 32] {
    let call_type = "lock(bytes32 fixedBytes32,uint16 unsigned16,uint32 unsigned32,uint64 unsigned64,string text,bytes bytes,bytes20 fixedBytes20,uint256 unsigned256)";
    let intent_type = "Intent(bytes20 identity,uint64 nonce,uint64 expiry,lock call)";
    let domain_type =
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

    let mut contract_word = [0u8; 32];
    contract_word[12..].copy_from_slice(&[0xB2; 20]);
    let domain_separator = keccak256(&[
        &keccak256(&[domain_type.as_bytes()]),
        &keccak256(&[b"ChainTorrent"]),
        &keccak256(&[b"1"]),
        &[0xB1; 32],
        &contract_word,
    ]);

    let call_hash = keccak256(&[
        &keccak256(&[call_type.as_bytes()]),
        &[0xC1; 32],
        &left_padded_word(&0x0C02_u16.to_be_bytes()),
        &left_padded_word(&0x0C03_0C03_u32.to_be_bytes()),
        &left_padded_word(&0x0C04_0C04_0C04_0C04_u64.to_be_bytes()),
        &keccak256(&[b"c5-text"]),
        &keccak256(&[&[0xC6, 0xC7, 0xC8]]),
        &right_padded_word(&[0xC9; 20]),
        &[0xCA; 32],
    ]);
    let mut intent_type_preimage = intent_type.as_bytes().to_vec();
    intent_type_preimage.extend_from_slice(call_type.as_bytes());
    let intent_hash = keccak256(&[
        &keccak256(&[&intent_type_preimage]),
        &right_padded_word(&[0xB3; 20]),
        &left_padded_word(&7_u64.to_be_bytes()),
        &left_padded_word(&0x0A0B_0C0D_0E0F_1011_u64.to_be_bytes()),
        &call_hash,
    ]);

    keccak256(&[&[0x19, 0x01], &domain_separator, &intent_hash])
}

fn assert_signed_intent_types_members(params: CreateEncodingParams) {
    let deps = build_create_encoding_deps(
        EvmFormsBuildingConsumer,
        CreateEncodingDepsOverrides {
            lookup: Some(lookup_encoding_declaration),
        },
    );
    let result = create_encoding(
        &deps,
        params,
        build_create_encoding_payload(Default::default()),
    );
    assert!(
        result.is_ok(),
        "create_encoding refused the declared selection"
    );
    let Ok(success) = result else { return };
    let Ok(forms) = success.output;
    let inputs = build_signed_intent_inputs(Default::default());
    let result = forms.signed_intent(
        build_signed_intent_params(Default::default()),
        build_signed_intent_payload(&inputs),
    );
    assert!(result.is_ok(), "signed_intent refused the admitted inputs");
    let Ok(success) = result else { return };

    assert_eq!(success.signed_intent.bytes, expected_signed_intent_digest());
}

/// Contract: the own entry `evm_signed_intent_types_its_members_by_the_names_its_encoder_returns`:
///   `lookup_encoding_declaration` over each member of `ENCODING_CONCRETES`,
///   then `create_encoding` with the `build_encoding_concrete` selection of a
///   member whose declaration carries `EncodingIdentifier::EthereumAbiV1`,
///   its consumer constructing `EvmForms::try_new` over the encoder it is
///   handed and calling `signed_intent` over inputs whose call holds one field
///   of each canonical field kind → the intent equals the EIP-712 digest
///   assembled from the `EncodingTypeName` members that selection's concrete
///   returns, each rendered by its declared `name()` spelling.
/// Arrange: for each member of `ENCODING_CONCRETES` whose declaration, read
///   through `lookup_encoding_declaration`, carries
///   `EncodingIdentifier::EthereumAbiV1`, the expected digest assembled in the
///   block from the literal type strings `Intent(bytes20 identity,uint64
///   nonce,uint64 expiry,lock call)lock(bytes32 fixedBytes32,uint16
///   unsigned16,uint32 unsigned32,uint64 unsigned64,string text,bytes
///   bytes,bytes20 fixedBytes20,uint256 unsigned256)`, each a declared
///   `EncodingTypeName::name()` spelling written as an independent literal
///   from the ABI specification and not read from the arrangement; for the
///   mock member `EncodingConcrete::Mock`, whose `type_name` mapping returns
///   only real `EncodingTypeName` members, `build_create_encoding_params` at
///   its defaults and the same declared spellings; the inputs from
///   `build_signed_intent_inputs` at their defaults, whose call holds the
///   eight fields; a subject that names a type itself, reads another
///   encoder's names, or names the fixed twenty-byte kind `address` fails.
/// Act:     `lookup_encoding_declaration` over each member, then
///   `create_encoding(&deps, selection, payload)` over
///   `EvmFormsBuildingConsumer`, then `signed_intent` over the forms it built.
/// Assert:  for each selection the factory result is `Ok`, and the `bytes` of
///   the intent equal the expected digest by `assert_eq!`.
/// Boundary: the crate-internal calls `lookup_encoding_declaration`,
///   `create_encoding`, the selected concrete's `type_name`,
///   `EvmForms::try_new`, and `signed_intent`; the chain of real functions is
///   those and the signed-intent form's `try_new`.
/// Mocked:  the encoding declaration lookup precedes the real factory chain,
///   and only the encoding family's mock concrete under the
///   `EncodingConcrete::Mock` member is mocked, so that run proves only that
///   the forms read the names an encoder returns; each run over a member
///   declaring `EncodingIdentifier::EthereumAbiV1` uses its real concrete.
#[test]
fn evm_signed_intent_types_its_members_by_the_names_its_encoder_returns() {
    // Arrange
    let lookup_deps = build_lookup_encoding_declaration_deps(Default::default());

    // Act
    for member in ENCODING_CONCRETES {
        let Ok(looked_up) = lookup_encoding_declaration(
            &lookup_deps,
            build_lookup_encoding_declaration_params(LookupEncodingDeclarationParamsOverrides {
                concrete: Some(*member),
            }),
            build_lookup_encoding_declaration_payload(Default::default()),
        );
        if looked_up.declaration.identifier != EncodingIdentifier::EthereumAbiV1 {
            continue;
        }
        assert_signed_intent_types_members(build_create_encoding_params(
            CreateEncodingParamsOverrides {
                selection: Some(build_encoding_concrete(*member, EncodingConcreteOverrides)),
            },
        ));
    }
    assert_signed_intent_types_members(build_create_encoding_params(Default::default()));
}
// evm_signed_intent_types_its_members_by_the_names_its_encoder_returns
