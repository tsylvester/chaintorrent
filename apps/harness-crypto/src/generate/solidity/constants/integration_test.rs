#![allow(clippy::expect_used, clippy::panic)]

use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsIdentifier, IChainForms,
    build_chain_forms_concrete,
};
use encoding::{
    CanonicalFieldKind, CreateEncodingParamsOverrides, ENCODING_CONCRETES, EncodingConcrete,
    EncodingIdentifier, IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload,
    build_create_encoding_params, build_encoding_concrete, lookup_encoding_declaration,
};
use envelope::{KeyAgreementDeclarationOverrides, build_key_agreement_declaration};
use kem::{KemDeclarationOverrides, build_kem_declaration};
use pairing::{
    AddG1Params, AddG1Payload, AddG2Params, AddG2Payload, CreatePairingParamsOverrides,
    DecodeG1Params, DecodeG2Params, DecodeScalarErrorReturn, DecodeScalarParams, G1GeneratorParams,
    G1GeneratorPayload, G2GeneratorParams, G2GeneratorPayload, IPairingArithmetic,
    IPairingReference, IsIdentityG1Params, IsIdentityG1Payload, IsIdentityG2Params,
    IsIdentityG2Payload, NegG1Params, NegG1Payload, NegG2Params, NegG2Payload, PAIRING_CONCRETES,
    PairingConcrete, PairingCurve, PrecompileEncoding, TargetGroupEncodingIdentifier,
    build_create_pairing_params, build_pairing_concrete,
};
use proof::{DeliveryProofDeclarationOverrides, build_delivery_proof_declaration};

use super::super::render::provides::{
    SolidityConstantNameConstructorParamsOverrides, SolidityConstantValue, SolidityLibraryEntry,
    SolidityLibraryEntryOverrides, SolidityStringLiteralConstructorParamsOverrides,
    build_solidity_constant_name, build_solidity_library_entry, build_solidity_string_literal,
};
use super::constants;
use super::provides::{
    ConstantsCaseParams, ConstantsCaseParamsOverrides, ConstantsCasePayload,
    ConstantsChainFormsCaseParams, ConstantsChainFormsCaseParamsOverrides,
    ConsumeConstantsCaseParams, ConsumeConstantsCasePayload, IConstantsCaseConsumer,
    build_constants_case_deps, build_constants_case_params, build_constants_case_payload,
    build_constants_chain_forms_case_params, build_constants_deps, build_constants_params,
    build_constants_payload, run_constants_case,
};

fn entry_named<'a>(entries: &'a [SolidityLibraryEntry], text: &str) -> &'a SolidityLibraryEntry {
    entries
        .iter()
        .find(|entry| {
            entry.name
                == build_solidity_constant_name(SolidityConstantNameConstructorParamsOverrides {
                    text: Some(text.to_string()),
                })
        })
        .expect("an entry under the name exists")
}

fn encoding_selection_declares_ethereum_abi(concrete: &&EncodingConcrete) -> bool {
    match lookup_encoding_declaration(
        &LookupEncodingDeclarationDeps,
        LookupEncodingDeclarationParams {
            concrete: **concrete,
        },
        LookupEncodingDeclarationPayload,
    ) {
        Ok(success) => success.declaration.identifier == EncodingIdentifier::EthereumAbiV1,
        Err(error) => match error {},
    }
}

fn case_params(
    pairing_concrete: PairingConcrete,
    encoding_concrete: EncodingConcrete,
    chain_forms_concrete: ChainFormsConcrete,
) -> ConstantsCaseParams {
    build_constants_case_params(ConstantsCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(build_pairing_concrete(pairing_concrete, Default::default())),
            ..Default::default()
        })),
        encoding: Some(build_create_encoding_params(
            CreateEncodingParamsOverrides {
                selection: Some(build_encoding_concrete(
                    encoding_concrete,
                    Default::default(),
                )),
            },
        )),
        chain_forms: Some({
            let chain_forms: ConstantsChainFormsCaseParams =
                build_constants_chain_forms_case_params(ConstantsChainFormsCaseParamsOverrides {
                    concrete: Some(build_chain_forms_concrete(
                        chain_forms_concrete,
                        Default::default(),
                    )),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                });
            chain_forms
        }),
    })
}

fn case_payload() -> ConstantsCasePayload {
    build_constants_case_payload(Default::default())
}

/// Contract: given the KEM, key-agreement, and delivery-proof declarations carrying
///   the tags each family's real concrete declares, `constants` returns `Ok` whose
///   entries `IDENTITY_TAG`, `POSSESSION_G1_TAG`, `POSSESSION_G2_TAG`,
///   `CHALLENGE_TAG`, and `WEIGHT_TAG` are `Bytes` holding the KEM declaration's
///   `identity_tag`, the key agreement's `possession_g1_tag` and
///   `possession_g2_tag`, and the delivery proof's `challenge_tag` and `weight_tag`,
///   each equal to the literal its owning node states.
/// Arrange: the declarations from `build_kem_declaration`,
///   `build_key_agreement_declaration`, and `build_delivery_proof_declaration`
///   overriding each tag with the literal its owning node, `kem/bb1_depth_one`,
///   `envelope/pairing_elgamal`, or `proof/schnorr_fs`, states for the real
///   concrete's tag, the tags differing from each other and from every builder
///   default; every concrete of both declared sets is the variation.
/// Act:    `run_constants_case` per member of each declared set, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: the entries `IDENTITY_TAG`, `POSSESSION_G1_TAG`, `POSSESSION_G2_TAG`,
///   `CHALLENGE_TAG`, and `WEIGHT_TAG` equal `SolidityLibraryEntry` values from
///   `build_solidity_library_entry` overriding `name` and `value` with `Bytes` of
///   the literal its owning node states for that tag.
/// Boundary: `constants` over the real `SolidityConstantName::try_new` and the real
///   pairing and forms concretes.
/// Mocked:  nothing, the declarations being builder data.
#[test]
fn the_entries_carry_each_declarations_domain_tag_under_its_own_name() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(KemDeclarationOverrides {
                identity_tag: Some(b"ChainTorrent-v1-kem-identity"),
                ..Default::default()
            });
            let key_agreement = build_key_agreement_declaration(KeyAgreementDeclarationOverrides {
                possession_g1_tag: Some(b"ChainTorrent-v1-envelope-possession-g1"),
                possession_g2_tag: Some(b"ChainTorrent-v1-envelope-possession-g2"),
                ..Default::default()
            });
            let delivery_proof =
                build_delivery_proof_declaration(DeliveryProofDeclarationOverrides {
                    challenge_tag: Some(b"ChainTorrent-v1-proof-challenge"),
                    weight_tag: Some(b"ChainTorrent-v1-proof-weight"),
                    ..Default::default()
                });

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let entries = result.expect("a supported version admits").entries;
            for (text, tag) in [
                ("IDENTITY_TAG", &b"ChainTorrent-v1-kem-identity"[..]),
                (
                    "POSSESSION_G1_TAG",
                    &b"ChainTorrent-v1-envelope-possession-g1"[..],
                ),
                (
                    "POSSESSION_G2_TAG",
                    &b"ChainTorrent-v1-envelope-possession-g2"[..],
                ),
                ("CHALLENGE_TAG", &b"ChainTorrent-v1-proof-challenge"[..]),
                ("WEIGHT_TAG", &b"ChainTorrent-v1-proof-weight"[..]),
            ] {
                assert_eq!(
                    entry_named(&entries, text),
                    &build_solidity_library_entry(SolidityLibraryEntryOverrides {
                        name: Some(build_solidity_constant_name(
                            SolidityConstantNameConstructorParamsOverrides {
                                text: Some(text.to_string()),
                            }
                        )),
                        value: Some(SolidityConstantValue::Bytes(tag.to_vec())),
                    })
                );
            }
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_entries_carry_each_declarations_domain_tag_under_its_own_name

/// Contract: given the params carry `DELIVERY_STATEMENT_VERSION_ONE`, `constants`
///   returns `Ok` whose entry `DELIVERY_STATEMENT_VERSION` is `Uint16` holding
///   `u16::from(DELIVERY_STATEMENT_VERSION_ONE.wire_code())` and whose entries
///   `PURPOSE_MINT`, `PURPOSE_TRANSFER`, `PURPOSE_GRANT`, and
///   `PURPOSE_REPLACEMENT` are `Uint16` holding the codes `DeliveryPurpose`
///   declares for `Mint`, `Transfer`, `Grant`, and `Replacement`, in
///   `DELIVERY_PURPOSES` order.
/// Arrange: `build_constants_params` at its default, `DELIVERY_STATEMENT_VERSION_ONE`;
///   the declarations at their defaults; every concrete of both declared sets is
///   the variation, the codes differing from each other so that swapped codes or a
///   reordering fail.
/// Act:    `run_constants_case` per member of each declared set, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: the entry `DELIVERY_STATEMENT_VERSION` equals `Uint16` of `u16::from`
///   over the wire-code literal `proof/factory` states for
///   `DELIVERY_STATEMENT_VERSION_ONE`, and the entries `PURPOSE_MINT`,
///   `PURPOSE_TRANSFER`, `PURPOSE_GRANT`, and `PURPOSE_REPLACEMENT` equal
///   `Uint16` of the literal codes `proof/mint_statement` states for `Mint`,
///   `Transfer`, `Grant`, and `Replacement`, their positions in the returned
///   entries following `DELIVERY_PURPOSES` order.
/// Boundary: `constants` over the real pairing and forms concretes.
/// Mocked:  nothing.
#[test]
fn the_entries_carry_the_statement_version_and_each_purpose_code_in_declared_order() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let entries = result.expect("a supported version admits").entries;
            for (index, (text, code)) in [
                ("DELIVERY_STATEMENT_VERSION", 1u16),
                ("PURPOSE_MINT", 1u16),
                ("PURPOSE_TRANSFER", 2u16),
                ("PURPOSE_GRANT", 3u16),
                ("PURPOSE_REPLACEMENT", 4u16),
            ]
            .iter()
            .enumerate()
            {
                assert_eq!(
                    &entries[5 + index],
                    &build_solidity_library_entry(SolidityLibraryEntryOverrides {
                        name: Some(build_solidity_constant_name(
                            SolidityConstantNameConstructorParamsOverrides {
                                text: Some(text.to_string()),
                            }
                        )),
                        value: Some(SolidityConstantValue::Uint16(*code)),
                    })
                );
            }
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_entries_carry_the_statement_version_and_each_purpose_code_in_declared_order

/// Contract: given the forms the chain-forms family hands the consumer and the
///   ABI concrete the encoding family hands it, `constants` returns `Ok` whose
///   entries `MINT_FIELDS` and `TRANSFER_FIELDS` are `String` holding the type
///   names the ABI concrete returns for the kinds of
///   `MintStatementDescription::FIELDS` and `TransferStatementDescription::FIELDS`
///   joined by `,` in field order, a fixed twenty-byte kind as `bytes20`; this
///   block proves the absorbed `KIND` outcomes of the four `chain-forms/factory`
///   round-trip entries the spec dispositions.
/// Arrange: the defaults; every concrete of both declared sets is the variation,
///   each sequence compared with its own literal.
/// Act:    `run_constants_case` per member of each declared set, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: the entry `MINT_FIELDS` equals `String` of the literal ABI type names
///   the block assembles from the field kinds `proof/mint_statement`'s
///   interaction spec lists, the forms' kinds, and each `EncodingTypeName`'s
///   declared spelling `encoding/abi` declares, joined by `,`, and the entry
///   `TRANSFER_FIELDS` equals `String` of the literal assembled likewise from
///   `proof/transfer_statement`'s spec, each built with
///   `build_solidity_string_literal`.
/// Boundary: `constants` over the real encoder's `type_name`,
///   `SolidityAbiType::try_new` and `as_str`, `SolidityStringLiteral::try_new`, and
///   the real forms concrete.
/// Mocked:  nothing.
#[test]
fn the_entries_carry_the_mint_and_transfer_field_sequences_over_the_chain_forms() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let entries = result.expect("a supported version admits").entries;
            for (text, sequence) in [
                (
                    "MINT_FIELDS",
                    [
                        "bytes32", "uint16", "uint256", "bytes20", "bytes32", "bytes32", "uint256",
                        "uint256", "uint64", "uint64", "uint16", "bytes20", "bytes20", "bytes",
                        "bytes", "bytes", "bytes", "bytes", "bytes", "bytes", "uint64", "bytes",
                        "bytes", "bytes", "bytes", "bytes",
                    ]
                    .join(","),
                ),
                (
                    "TRANSFER_FIELDS",
                    [
                        "bytes32", "uint16", "uint256", "bytes20", "bytes32", "bytes32", "uint256",
                        "uint256", "uint64", "uint64", "uint16", "bytes20", "bytes20", "bytes",
                        "bytes", "bytes", "bytes", "bytes", "bytes", "bytes", "bytes", "bytes",
                        "bytes", "bytes", "bytes", "uint64", "bytes", "bytes", "bytes", "bytes",
                        "bytes", "bytes",
                    ]
                    .join(","),
                ),
            ] {
                assert_eq!(
                    entry_named(&entries, text),
                    &build_solidity_library_entry(SolidityLibraryEntryOverrides {
                        name: Some(build_solidity_constant_name(
                            SolidityConstantNameConstructorParamsOverrides {
                                text: Some(text.to_string()),
                            }
                        )),
                        value: Some(SolidityConstantValue::String(
                            build_solidity_string_literal(
                                SolidityStringLiteralConstructorParamsOverrides {
                                    text: Some(sequence),
                                }
                            )
                        )),
                    })
                );
            }
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_entries_carry_the_mint_and_transfer_field_sequences_over_the_chain_forms

/// Contract: given a pairing of `PAIRING_CONCRETES`, `constants` returns `Ok` whose
///   member `cell_values.scalar_field_order` holds 32 bytes the same pairing's
///   `decode_scalar` refuses with `NonCanonical` and whose bytes less one it
///   admits.
/// Arrange: the defaults; every concrete of `PAIRING_CONCRETES` is the variation,
///   so a constant, a truncated, a little-endian, or an off-by-one order fails.
/// Act:    `run_constants_case` per member of `PAIRING_CONCRETES`, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: in place in the consumer's method, the received pairing's
///   `decode_scalar` over the member's bytes returns
///   `Err(DecodeScalarErrorReturn::NonCanonical)` whole, and over the member's
///   bytes less one returns `Ok`.
/// Boundary: `constants`, with the real `decode_scalar` as the oracle.
/// Mocked:  nothing.
#[test]
fn the_record_carries_the_scalar_field_order_as_32_big_endian_bytes() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let scalar_field_order = result
                .expect("a supported version admits")
                .cell_values
                .scalar_field_order;
            assert_eq!(
                payload
                    .pairing
                    .decode_scalar(DecodeScalarParams, &scalar_field_order)
                    .err(),
                Some(DecodeScalarErrorReturn::NonCanonical)
            );
            let mut less_one = scalar_field_order;
            less_one[31] -= 1;
            assert!(
                payload
                    .pairing
                    .decode_scalar(DecodeScalarParams, &less_one)
                    .is_ok()
            );
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_record_carries_the_scalar_field_order_as_32_big_endian_bytes

/// Contract: given a pairing of `PAIRING_CONCRETES`, `constants` returns `Ok` whose
///   members `cell_values.g1_generator` and `cell_values.g2_generator` are bytes
///   the same pairing's `decode_g1` and `decode_g2` admit, each decoded point's
///   sum with the negation of that group's generator being the identity.
/// Arrange: the defaults; every concrete of `PAIRING_CONCRETES` is the variation,
///   so a member holding the other group's generator or another point fails at
///   the decoder.
/// Act:    `run_constants_case` per member of `PAIRING_CONCRETES`, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: in place in the consumer's method, the received pairing's `decode_g1`
///   and `decode_g2` over the members' bytes return `Ok`; the sum of each decoded
///   point with the negation of that group's generator satisfies `is_identity_g1`
///   or `is_identity_g2`.
/// Boundary: `constants` over the real pairing, with the decoders and group
///   operations as the oracle.
/// Mocked:  nothing.
#[test]
fn the_record_carries_the_generators_precompile_encodings() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let cell_values = result.expect("a supported version admits").cell_values;

            let decoded_g1 = payload
                .pairing
                .decode_g1(DecodeG1Params, &cell_values.g1_generator)
                .expect("the g1_generator encoding decodes");
            let Ok(generator) = payload
                .pairing
                .g1_generator(G1GeneratorParams, G1GeneratorPayload);
            let Ok(negation) = payload.pairing.neg_g1(
                NegG1Params,
                NegG1Payload {
                    point: generator.point,
                },
            );
            let Ok(sum) = payload.pairing.add_g1(
                AddG1Params,
                AddG1Payload {
                    left: decoded_g1.point,
                    right: negation.negation,
                },
            );
            let Ok(identity) = payload
                .pairing
                .is_identity_g1(IsIdentityG1Params, IsIdentityG1Payload { point: sum.sum });
            assert!(identity.is_identity);

            let decoded_g2 = payload
                .pairing
                .decode_g2(DecodeG2Params, &cell_values.g2_generator)
                .expect("the g2_generator encoding decodes");
            let Ok(generator) = payload
                .pairing
                .g2_generator(G2GeneratorParams, G2GeneratorPayload);
            let Ok(negation) = payload.pairing.neg_g2(
                NegG2Params,
                NegG2Payload {
                    point: generator.point,
                },
            );
            let Ok(sum) = payload.pairing.add_g2(
                AddG2Params,
                AddG2Payload {
                    left: decoded_g2.point,
                    right: negation.negation,
                },
            );
            let Ok(identity) = payload
                .pairing
                .is_identity_g2(IsIdentityG2Params, IsIdentityG2Payload { point: sum.sum });
            assert!(identity.is_identity);
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_record_carries_the_generators_precompile_encodings

/// Contract: given a pairing of `PAIRING_CONCRETES`, `constants` returns `Ok`
///   whose member `cell_values.second_group_arithmetic` is `false` for a pairing
///   whose declaration carries `PrecompileEncoding::Eip196Eip197` and `true` for
///   `PrecompileEncoding::Eip2537`, and whose members `cell_values.curve_name`
///   and `cell_values.precompile_encoding` hold the canonical spellings the
///   pairing's declaration carries.
/// Arrange: the defaults; every concrete of `PAIRING_CONCRETES` is the variation,
///   which holds a pairing of each precompile encoding, so a constant fails.
/// Act:    `run_constants_case` per member of `PAIRING_CONCRETES`, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: in place in the consumer's method, the member
///   `cell_values.second_group_arithmetic` equals `false` where
///   `payload.pairing_declaration.precompile_encoding` is `Eip196Eip197` and
///   `true` where it is `Eip2537`, the expectation keyed on the encoding and not
///   on `verifier_group_arithmetic`, and the members `cell_values.curve_name`
///   and `cell_values.precompile_encoding` equal the canonical spellings
///   `payload.pairing_declaration.curve.name()` and
///   `payload.pairing_declaration.precompile_encoding.name()` render — `bn254`
///   and `eip196_eip197` for the BN-254 pairings — each compared as an
///   independent literal, never `Debug` text.
/// Boundary: `constants` over the real pairing and forms concretes.
/// Mocked:  nothing.
#[test]
fn the_record_carries_the_verifier_form_the_pairing_declares() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let cell_values = result.expect("a supported version admits").cell_values;
            let expected = match payload.pairing_declaration.precompile_encoding {
                PrecompileEncoding::Eip196Eip197 => false,
                PrecompileEncoding::Eip2537 => true,
            };
            assert_eq!(cell_values.second_group_arithmetic, expected);
            let expected_curve_name = match payload.pairing_declaration.curve {
                PairingCurve::Bn254 => "bn254",
                PairingCurve::Bls12381 => "bls12381",
            };
            let expected_precompile_encoding = match payload.pairing_declaration.precompile_encoding
            {
                PrecompileEncoding::Eip196Eip197 => "eip196_eip197",
                PrecompileEncoding::Eip2537 => "eip2537",
            };
            assert_eq!(cell_values.curve_name, expected_curve_name);
            assert_eq!(
                cell_values.precompile_encoding,
                expected_precompile_encoding
            );
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_record_carries_the_verifier_form_the_pairing_declares

/// Contract: given a concrete of each declared set, `constants` returns `Ok` whose
///   entry names, in order, are `IDENTITY_TAG`, `POSSESSION_G1_TAG`,
///   `POSSESSION_G2_TAG`, `CHALLENGE_TAG`, `WEIGHT_TAG`, `DELIVERY_STATEMENT_VERSION`,
///   `PURPOSE_MINT`, `PURPOSE_TRANSFER`, `PURPOSE_GRANT`, `PURPOSE_REPLACEMENT`,
///   `MINT_FIELDS`, `TRANSFER_FIELDS`, `KEY_IDENTIFIER_DOMAIN_TAG`,
///   `INTENT_DOMAIN_NAME`, `INTENT_DOMAIN_VERSION`, `INTENT_STRUCT_NAME`,
///   `INTENT_MEMBER_IDENTITY`, `INTENT_MEMBER_NONCE`, `INTENT_MEMBER_EXPIRY`,
///   `INTENT_MEMBER_CALL`, `NONCE_KIND_TYPE_NAME`, `EXPIRY_KIND_TYPE_NAME`,
///   `FIXED_BYTES32_TYPE_NAME`, `UNSIGNED16_TYPE_NAME`, `UNSIGNED32_TYPE_NAME`,
///   `UNSIGNED64_TYPE_NAME`, `TEXT_TYPE_NAME`, `BYTES_TYPE_NAME`,
///   `FIXED_BYTES20_TYPE_NAME`, and `UNSIGNED256_TYPE_NAME`.
/// Arrange: the defaults; every concrete of both declared sets is the variation.
/// Act:    `run_constants_case` per member of each declared set, the consumer's
///   method calling `constants::<P, E, F>` and returning the entries as its output.
/// Assert: the names of the returned entries, read in order, equal the names the
///   entry lists in the order it lists them, each built with
///   `build_solidity_constant_name`.
/// Boundary: `constants` over the real pairing and forms concretes.
/// Mocked:  nothing.
#[test]
fn the_entries_are_listed_in_declared_order() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = Vec<SolidityLibraryEntry>;

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            )
            .expect("a supported version admits")
            .entries
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                let entries = run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran")
                .output;

                // Assert
                let names: Vec<_> = entries.iter().map(|entry| entry.name.clone()).collect();
                let expected: Vec<_> = [
                    "IDENTITY_TAG",
                    "POSSESSION_G1_TAG",
                    "POSSESSION_G2_TAG",
                    "CHALLENGE_TAG",
                    "WEIGHT_TAG",
                    "DELIVERY_STATEMENT_VERSION",
                    "PURPOSE_MINT",
                    "PURPOSE_TRANSFER",
                    "PURPOSE_GRANT",
                    "PURPOSE_REPLACEMENT",
                    "MINT_FIELDS",
                    "TRANSFER_FIELDS",
                    "KEY_IDENTIFIER_DOMAIN_TAG",
                    "INTENT_DOMAIN_NAME",
                    "INTENT_DOMAIN_VERSION",
                    "INTENT_STRUCT_NAME",
                    "INTENT_MEMBER_IDENTITY",
                    "INTENT_MEMBER_NONCE",
                    "INTENT_MEMBER_EXPIRY",
                    "INTENT_MEMBER_CALL",
                    "NONCE_KIND_TYPE_NAME",
                    "EXPIRY_KIND_TYPE_NAME",
                    "FIXED_BYTES32_TYPE_NAME",
                    "UNSIGNED16_TYPE_NAME",
                    "UNSIGNED32_TYPE_NAME",
                    "UNSIGNED64_TYPE_NAME",
                    "TEXT_TYPE_NAME",
                    "BYTES_TYPE_NAME",
                    "FIXED_BYTES20_TYPE_NAME",
                    "UNSIGNED256_TYPE_NAME",
                ]
                .iter()
                .map(|text| {
                    build_solidity_constant_name(SolidityConstantNameConstructorParamsOverrides {
                        text: Some(text.to_string()),
                    })
                })
                .collect();
                assert_eq!(names, expected);
            }
        }
    }
}
// the_entries_are_listed_in_declared_order

/// Contract: the absorbed entry
///   `libraries_sharing_an_identifier_return_the_same_scalar_field_order`: given
///   any two concretes whose declared target-group encoding identifiers are equal,
///   the `scalar_field_order` members `constants` returns are equal.
/// Arrange: the defaults; every concrete of `PAIRING_CONCRETES` is the variation,
///   whose declared set holds libraries that share an identifier and libraries
///   that do not, so a constant order or an order read from the wrong pairing
///   fails.
/// Act:    `run_constants_case` per member of `PAIRING_CONCRETES`, the consumer's
///   method calling `constants::<P, E, F>` and returning
///   `payload.pairing_declaration.target_group_encoding` with the
///   `cell_values.scalar_field_order` member as its output.
/// Assert: any two outputs whose identifiers are equal hold equal members.
/// Boundary: `constants` over every real pairing concrete, the comparison made
///   across the runs.
/// Mocked:  nothing.
#[test]
fn libraries_sharing_an_identifier_carry_the_same_scalar_field_order() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = (TargetGroupEncodingIdentifier, [u8; 32]);

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            (
                payload.pairing_declaration.target_group_encoding,
                result
                    .expect("a supported version admits")
                    .cell_values
                    .scalar_field_order,
            )
        }
    }

    // Act — over the declared sets
    let mut outputs = Vec::new();
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                outputs.push(
                    run_constants_case(
                        &build_constants_case_deps(Consumer, Default::default()),
                        case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                        case_payload(),
                    )
                    .expect("every factory ran")
                    .output,
                );
            }
        }
    }

    // Assert
    for (i, (identifier_a, member_a)) in outputs.iter().enumerate() {
        for (identifier_b, member_b) in outputs.iter().skip(i + 1) {
            if identifier_a == identifier_b {
                assert_eq!(member_a, member_b);
            }
        }
    }
}
// libraries_sharing_an_identifier_carry_the_same_scalar_field_order

/// Contract: given the forms the chain-forms family hands the consumer,
///   `constants` returns `Ok` whose entry `KEY_IDENTIFIER_DOMAIN_TAG` is `Bytes`
///   holding the handed forms' declaration's `key_identifier_domain_tag`, and
///   whose entries `INTENT_DOMAIN_NAME`, `INTENT_DOMAIN_VERSION`,
///   `INTENT_STRUCT_NAME`, `INTENT_MEMBER_IDENTITY`, `INTENT_MEMBER_NONCE`,
///   `INTENT_MEMBER_EXPIRY`, and `INTENT_MEMBER_CALL` are `String` holding the
///   declaration's `intent_domain_name`, `intent_domain_version`,
///   `intent_struct_name`, and `intent_member_names`' `identity`, `nonce`,
///   `expiry`, and `call`, each equal to the field of the same name of the
///   declaration `ConsumeChainFormsPayload` carried.
/// Arrange: the defaults; every concrete of both declared sets is the variation,
///   each expectation read from the declaration `ConsumeChainFormsPayload`
///   carried, so a literal or another field's value fails.
/// Act:    `run_constants_case` per member of each declared set, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: in place in the consumer's method, for each name the contract lists,
///   the entry read by its name equals `build_solidity_library_entry` over that
///   name and `SolidityConstantValue::Bytes` of
///   `payload.chain_forms_declaration.key_identifier_domain_tag` or
///   `SolidityConstantValue::String` of `build_solidity_string_literal` over the
///   field of the same name of `payload.chain_forms_declaration`.
/// Boundary: `constants` over the real forms concrete and the real
///   `SolidityStringLiteral::try_new`.
/// Mocked:  nothing.
#[test]
fn the_entries_carry_the_signed_intent_values_the_forms_declare() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let entries = result.expect("a supported version admits").entries;
            assert_eq!(
                entry_named(&entries, "KEY_IDENTIFIER_DOMAIN_TAG"),
                &build_solidity_library_entry(SolidityLibraryEntryOverrides {
                    name: Some(build_solidity_constant_name(
                        SolidityConstantNameConstructorParamsOverrides {
                            text: Some("KEY_IDENTIFIER_DOMAIN_TAG".to_string()),
                        }
                    )),
                    value: Some(SolidityConstantValue::Bytes(
                        payload
                            .chain_forms_declaration
                            .key_identifier_domain_tag
                            .to_vec(),
                    )),
                })
            );
            for (text, field) in [
                (
                    "INTENT_DOMAIN_NAME",
                    payload.chain_forms_declaration.intent_domain_name,
                ),
                (
                    "INTENT_DOMAIN_VERSION",
                    payload.chain_forms_declaration.intent_domain_version,
                ),
                (
                    "INTENT_STRUCT_NAME",
                    payload.chain_forms_declaration.intent_struct_name,
                ),
                (
                    "INTENT_MEMBER_IDENTITY",
                    payload.chain_forms_declaration.intent_member_names.identity,
                ),
                (
                    "INTENT_MEMBER_NONCE",
                    payload.chain_forms_declaration.intent_member_names.nonce,
                ),
                (
                    "INTENT_MEMBER_EXPIRY",
                    payload.chain_forms_declaration.intent_member_names.expiry,
                ),
                (
                    "INTENT_MEMBER_CALL",
                    payload.chain_forms_declaration.intent_member_names.call,
                ),
            ] {
                assert_eq!(
                    entry_named(&entries, text),
                    &build_solidity_library_entry(SolidityLibraryEntryOverrides {
                        name: Some(build_solidity_constant_name(
                            SolidityConstantNameConstructorParamsOverrides {
                                text: Some(text.to_string()),
                            }
                        )),
                        value: Some(SolidityConstantValue::String(
                            build_solidity_string_literal(
                                SolidityStringLiteralConstructorParamsOverrides {
                                    text: Some(field.to_string()),
                                }
                            )
                        )),
                    })
                );
            }
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_entries_carry_the_signed_intent_values_the_forms_declare

/// Contract: given the forms the chain-forms family hands the consumer and the
///   ABI concrete the encoding family hands it, `constants` returns `Ok` whose
///   entries `NONCE_KIND_TYPE_NAME` and `EXPIRY_KIND_TYPE_NAME` are `String` of
///   the name the ABI concrete returns for
///   `payload.chain_forms_declaration.nonce_kind` and
///   `payload.chain_forms_declaration.expiry_kind`, and
///   `FIXED_BYTES32_TYPE_NAME`, `UNSIGNED16_TYPE_NAME`, `UNSIGNED32_TYPE_NAME`,
///   `UNSIGNED64_TYPE_NAME`, `TEXT_TYPE_NAME`, `BYTES_TYPE_NAME`,
///   `FIXED_BYTES20_TYPE_NAME`, and `UNSIGNED256_TYPE_NAME` are `String` of the
///   name the ABI concrete returns for each member of `CANONICAL_FIELD_KINDS` in
///   declared order, the fixed twenty-byte kind `bytes20` and never `address`.
/// Arrange: the defaults; every concrete of both declared sets is the variation,
///   the literals assembled from each `EncodingTypeName`'s declared spelling
///   `encoding/abi` declares and the received forms' declared kinds.
/// Act:    `run_constants_case` per member of each declared set, the consumer's
///   method calling `constants::<P, E, F>`.
/// Assert: in place in the consumer's method, for each name the contract lists,
///   the entry read by its name equals `build_solidity_library_entry` over that
///   name and `SolidityConstantValue::String` of `build_solidity_string_literal`
///   over the declared spelling `encoding/abi` declares for the kind's
///   `EncodingTypeName`, the nonce and expiry names keyed on
///   `payload.chain_forms_declaration`.
/// Boundary: `constants` over the real encoder's `type_name`,
///   `SolidityAbiType::try_new` and `as_str`, and `SolidityStringLiteral::try_new`.
/// Mocked:  nothing.
#[test]
fn the_entries_carry_the_nonce_expiry_and_each_kinds_type_names() {
    struct Consumer;

    impl IConstantsCaseConsumer for Consumer {
        type Output = ();

        fn consume_constants_case<
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
        >(
            &self,
            _params: ConsumeConstantsCaseParams,
            payload: ConsumeConstantsCasePayload<'_, P, E, F>,
        ) -> Self::Output {
            // Arrange
            let kem = build_kem_declaration(Default::default());
            let key_agreement = build_key_agreement_declaration(Default::default());
            let delivery_proof = build_delivery_proof_declaration(Default::default());

            // Act
            let result = constants::<P, E, F>(
                &build_constants_deps(payload.pairing, payload.encoder, Default::default()),
                build_constants_params(Default::default()),
                build_constants_payload(
                    &kem,
                    &key_agreement,
                    &delivery_proof,
                    payload.pairing_declaration,
                    payload.chain_forms_declaration,
                    Default::default(),
                ),
            );

            // Assert
            let abi_name = |kind: CanonicalFieldKind| match kind {
                CanonicalFieldKind::FixedBytes32 => "bytes32",
                CanonicalFieldKind::Unsigned16 => "uint16",
                CanonicalFieldKind::Unsigned32 => "uint32",
                CanonicalFieldKind::Unsigned64 => "uint64",
                CanonicalFieldKind::Text => "string",
                CanonicalFieldKind::Bytes => "bytes",
                CanonicalFieldKind::FixedBytes20 => "bytes20",
                CanonicalFieldKind::Unsigned256 => "uint256",
            };
            let entries = result.expect("a supported version admits").entries;
            for (text, type_name) in [
                (
                    "NONCE_KIND_TYPE_NAME",
                    abi_name(payload.chain_forms_declaration.nonce_kind),
                ),
                (
                    "EXPIRY_KIND_TYPE_NAME",
                    abi_name(payload.chain_forms_declaration.expiry_kind),
                ),
                (
                    "FIXED_BYTES32_TYPE_NAME",
                    abi_name(CanonicalFieldKind::FixedBytes32),
                ),
                (
                    "UNSIGNED16_TYPE_NAME",
                    abi_name(CanonicalFieldKind::Unsigned16),
                ),
                (
                    "UNSIGNED32_TYPE_NAME",
                    abi_name(CanonicalFieldKind::Unsigned32),
                ),
                (
                    "UNSIGNED64_TYPE_NAME",
                    abi_name(CanonicalFieldKind::Unsigned64),
                ),
                ("TEXT_TYPE_NAME", abi_name(CanonicalFieldKind::Text)),
                ("BYTES_TYPE_NAME", abi_name(CanonicalFieldKind::Bytes)),
                (
                    "FIXED_BYTES20_TYPE_NAME",
                    abi_name(CanonicalFieldKind::FixedBytes20),
                ),
                (
                    "UNSIGNED256_TYPE_NAME",
                    abi_name(CanonicalFieldKind::Unsigned256),
                ),
            ] {
                assert_eq!(
                    entry_named(&entries, text),
                    &build_solidity_library_entry(SolidityLibraryEntryOverrides {
                        name: Some(build_solidity_constant_name(
                            SolidityConstantNameConstructorParamsOverrides {
                                text: Some(text.to_string()),
                            }
                        )),
                        value: Some(SolidityConstantValue::String(
                            build_solidity_string_literal(
                                SolidityStringLiteralConstructorParamsOverrides {
                                    text: Some(type_name.to_string()),
                                }
                            )
                        )),
                    })
                );
            }
        }
    }

    // Act — over the declared sets
    for pairing_concrete in PAIRING_CONCRETES {
        for chain_forms_concrete in CHAIN_FORMS_CONCRETES {
            for encoding_concrete in ENCODING_CONCRETES
                .iter()
                .filter(encoding_selection_declares_ethereum_abi)
            {
                run_constants_case(
                    &build_constants_case_deps(Consumer, Default::default()),
                    case_params(*pairing_concrete, *encoding_concrete, *chain_forms_concrete),
                    case_payload(),
                )
                .expect("every factory ran");
            }
        }
    }
}
// the_entries_carry_the_nonce_expiry_and_each_kinds_type_names
