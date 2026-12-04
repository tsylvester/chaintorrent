#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::{CHAIN_FORMS_CONCRETES, ChainFormsIdentifier, IChainForms};
use encoding::{
    CanonicalFieldKind, CreateEncodingParamsOverrides, DecodeParams, ENCODING_CONCRETES,
    EncodingConcrete, EncodingIdentifier, IDecoderAdapter, IEncoderAdapter, IEncodingContract,
    LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload,
    build_create_encoding_params, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementParamsOverrides, IKeyAgreementAdapter, KEY_AGREEMENT_CONCRETES,
    build_create_key_agreement_params,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarErrorReturn, HashToScalarIdentifier, LookupHashToScalarDeclarationDeps,
    LookupHashToScalarDeclarationParams, LookupHashToScalarDeclarationPayload,
    MockIHashToScalarAdapterFailureMode, build_create_hash_to_scalar_params,
    lookup_hash_to_scalar_declaration,
};
use hashing::{Root, RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParams, CreateKemParamsOverrides, ICredentialKemAdapter, KEM_CONCRETES,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    build_create_kem_params, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, ISampleUniformScalar,
    PAIRING_CONCRETES, SampleUniformScalarErrorReturn,
    TargetGroupEncodingIdentifier, VerifierGroupArithmetic, build_create_pairing_params,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT,
    DELIVERY_PURPOSE_TRANSFER, IDeliveryProofAdapter, MintPurpose, TransferPurpose,
    build_create_delivery_proof_params, build_delivery_context,
};
use random::{
    CreateRandomSourceParamsOverrides, RANDOM_SOURCE_KINDS, build_create_random_source_params,
};
use std::cell::RefCell;

use super::super::factory::provides::{
    EmitErrorReturn, EmitPayloadOverrides, EmitReturn, IGenerateAdapter,
    MsmTermCountConstructorParamsOverrides, VectorCountConstructorParamsOverrides, VectorKind,
    VectorKindSettings, VectorKindSettingsOverrides, VectorKindSize, build_emit_params,
    build_emit_payload, build_msm_term_count, build_vector_count, build_vector_kind_settings,
};
use super::challenge_vectors::provides::{build_challenge_vector_description, challenge_vectors};
use super::constants::provides::{
    CellValuesDescriptionConstructorParamsOverrides, ConstantsDeps, ConstantsErrorReturn,
    ConstantsParams, ConstantsPayload, ConstantsReturn, build_cell_values_description, constants,
};
use super::group_vectors::provides::{
    build_group_operation_vector_description, build_pairing_check_vector_description, group_vectors,
};
use super::interface::{
    ConsumeSolidityGenerateCaseParams, ConsumeSolidityGenerateCasePayload,
    ISolidityGenerateCaseConsumer, SolidityGenerateErrorReturn,
};
use super::mapping_vectors::provides::{
    MappingVectorsErrorReturn, build_hash_to_scalar_vector_description,
    build_identity_mapping_vector_description, mapping_vectors,
};
use super::mock::*;
use super::possession_vectors::provides::{
    POSSESSION_VECTOR_MEMBER_NAMES, PossessionVectorDescription,
    build_possession_vector_description, possession_vectors,
};
use super::proof_vectors::provides::{
    build_mint_proof_vector_description, build_transfer_proof_vector_description, proof_vectors,
};
use super::rejection_vectors::provides::{build_rejection_vector_description, rejection_vectors};
use super::render::provides::{
    SolidityCompilerVersionOverrides, SolidityConstantNameConstructorParamsOverrides,
    SolidityLibraryNameConstructorParamsOverrides, SolidityMemberNameConstructorParamsOverrides,
    SolidityRecordDeclarationsTryNewErrorReturn, SolidityTypeNameConstructorParamsOverrides,
    SpdxLicenseIdentifierConstructorParamsOverrides, build_solidity_compiler_version,
    build_solidity_constant_name, build_solidity_library_name, build_solidity_member_name,
    build_solidity_type_name, build_spdx_license_identifier, render,
};
use super::settings::provides::{
    GeneratedDirectoryConstructorParamsOverrides, GeneratedFileNameConstructorParamsOverrides,
    SOLIDITY_GENERATE_DECLARATION, SolidityGenerateSettings, SolidityGenerateSettingsOverrides,
    SolidityLibraryNamesOverrides, build_generated_directory, build_generated_file_name,
    build_solidity_generate_settings, build_solidity_library_names,
};

/// Contract: `emit` writes each emitted kind's file in declared order, then the
///   constants library's file, then the records library's, each vector file
///   under the root, the generated directory's segments, and the cell
///   directory's two segments and each library directly under the generated
///   directory, each existing.
/// Arrange: `generated_directory` of two distinct segments and file names
///   distinct across the kinds and the libraries; every case the private
///   surface names: `PAIRING_CONCRETES` × the members of
///   `HASH_TO_SCALAR_CONCRETES` whose looked-up declarations carry
///   `Keccak256V1` × the members of `ENCODING_CONCRETES` whose looked-up
///   declarations carry `EthereumAbiV1` × `CHAIN_FORMS_CONCRETES` ×
///   `KEM_CONCRETES` over the scopes each looked-up declaration reports ×
///   `KEY_AGREEMENT_CONCRETES` ×
///   `DELIVERY_PROOF_CONCRETES` over every member of `RANDOM_SOURCE_KINDS`.
/// Act:    `emit(build_emit_params(Default::default()), payload)` in the case
///   consumer's method, once per case through `run_solidity_generate_case`.
/// Assert: the runner's return `is_ok()`; `files` holds one entry per expected
///   path in order, each entry's `path` equal to it and existing, the entry's
///   `kind` `Some` of the kind whose file it is for a vector file and `None`
///   for a library, where the cell directory's segments are the names the
///   case's pairing's and encoder's declarations supply and the second-group
///   kinds are present only where the case's pairing declares second-group
///   arithmetic.
/// Boundary: `emit` and the real chain `create_pairing` → `create_hash_to_scalar`
///   → `create_encoding` → `create_chain_forms` → `create_kem` →
///   `create_key_agreement` → `create_delivery_proof` → `create_random_source`.
/// Mocked:   the filesystem — a directory beneath the operating system's
///   temporary directory — and the operating system's generator, running real.
#[test]
fn emit_writes_each_emitted_kind_then_both_libraries_in_write_order_under_the_cell_directory() {
    // Arrange
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        generated_directory: Some(build_generated_directory(
            GeneratedDirectoryConstructorParamsOverrides {
                segments: Some(vec![
                    build_generated_file_name(GeneratedFileNameConstructorParamsOverrides {
                        text: Some("alpha".to_string()),
                    }),
                    build_generated_file_name(GeneratedFileNameConstructorParamsOverrides {
                        text: Some("beta".to_string()),
                    }),
                ]),
            },
        )),
        constants_library: Some(build_solidity_library_names(
            SolidityLibraryNamesOverrides {
                file_name: Some(build_generated_file_name(
                    GeneratedFileNameConstructorParamsOverrides {
                        text: Some("CaseConstants.sol".to_string()),
                    },
                )),
                library_name: Some(build_solidity_library_name(
                    SolidityLibraryNameConstructorParamsOverrides {
                        text: Some("CaseConstants".to_string()),
                    },
                )),
            },
        )),
        records_library: Some(build_solidity_library_names(
            SolidityLibraryNamesOverrides {
                file_name: Some(build_generated_file_name(
                    GeneratedFileNameConstructorParamsOverrides {
                        text: Some("CaseRecords.sol".to_string()),
                    },
                )),
                library_name: Some(build_solidity_library_name(
                    SolidityLibraryNameConstructorParamsOverrides {
                        text: Some("CaseRecords".to_string()),
                    },
                )),
            },
        )),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
        cell: RefCell<Option<(&'static str, &'static str)>>,
        arithmetic: RefCell<Option<VerifierGroupArithmetic>>,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            *self.cell.borrow_mut() = Some((
                payload.pairing_declaration.concrete.name(),
                payload.encoding_declaration.concrete.name(),
            ));
            *self.arithmetic.borrow_mut() = Some(payload.pairing_declaration.verifier_group_arithmetic);
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let deps = build_solidity_generate_case_deps(
                                        Case {
                                            settings: settings.clone(),
                                            cell: RefCell::new(None),
                                            arithmetic: RefCell::new(None),
                                        },
                                        Default::default(),
                                    );
                                    let result = run_solidity_generate_case(
                                        &deps,
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let (concrete_name, encoding_name) =
                                        (*deps.consumer.cell.borrow()).expect("the case ran");
                                    let arithmetic =
                                        (*deps.consumer.arithmetic.borrow()).expect("the case ran");
                                    let emitted: Vec<VectorKind> = SOLIDITY_GENERATE_DECLARATION
                                        .kinds
                                        .iter()
                                        .filter(|declaration| match arithmetic {
                                            VerifierGroupArithmetic::FirstGroupOnly => {
                                                !declaration.requires_second_group_arithmetic
                                            }
                                            VerifierGroupArithmetic::BothGroups => true,
                                        })
                                        .map(|declaration| declaration.kind)
                                        .collect();
                                    let result = result.expect("the case chain runs clean").output;
                                    let Ok(success) = result else {
                                        panic!("emit admits the case's arrangement")
                                    };
                                    assert_eq!(success.files.len(), emitted.len() + 2);
                                    for (index, kind) in emitted.iter().enumerate() {
                                        let names = settings
                                            .kinds
                                            .iter()
                                            .find(|entry| entry.kind == *kind)
                                            .map(|entry| &entry.names)
                                            .expect("the settings hold every emitted kind");
                                        let expected = root
                                            .join("alpha")
                                            .join("beta")
                                            .join(concrete_name)
                                            .join(encoding_name)
                                            .join(names.file_name.as_str());
                                        assert_eq!(success.files[index].kind, Some(kind.name()));
                                        assert_eq!(success.files[index].path, expected);
                                        assert!(expected.exists());
                                    }
                                    let constants_path = root
                                        .join("alpha")
                                        .join("beta")
                                        .join(settings.constants_library.file_name.as_str());
                                    assert_eq!(success.files[emitted.len()].kind, None);
                                    assert_eq!(success.files[emitted.len()].path, constants_path);
                                    assert!(constants_path.exists());
                                    let records_path = root
                                        .join("alpha")
                                        .join("beta")
                                        .join(settings.records_library.file_name.as_str());
                                    assert_eq!(success.files[emitted.len() + 1].kind, None);
                                    assert_eq!(success.files[emitted.len() + 1].path, records_path);
                                    assert!(records_path.exists());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// emit_writes_each_emitted_kind_then_both_libraries_in_write_order_under_the_cell_directory

/// Contract: each kind's file holds one hex line per record at the kind's
///   admitted size, each line `0x` and lowercase hex, each file ending in a
///   line feed.
/// Arrange: `sizes` with every kind's count distinct from every other's, the
///   term count and the message length distinct from the counts, and two
///   identities; every case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: each drawn kind's file holds its count of lines except the
///   challenge kind's, which holds twice its count, the hash-to-scalar file
///   holds its count for each of the identity, possession first-group,
///   possession second-group, challenge, and weight domain tags, the
///   identity-mapping file holds one line per configured identity, the
///   decode-rejection file holds the lines the case's pairing's declaration
///   enumerates for the kind, and the cell-values file holds the one record
///   `constants` returns, every line `0x` followed by an even run of
///   lowercase hex digits, each file ending in `\n` and holding no empty
///   line.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn each_kinds_file_holds_one_hex_line_per_record_at_its_admitted_size() {
    // Arrange
    let count = |value: u32| {
        build_vector_count(VectorCountConstructorParamsOverrides { count: Some(value) })
    };
    let drawn = |kind: VectorKind, value: u32| {
        build_vector_kind_settings(VectorKindSettingsOverrides {
            kind: Some(kind),
            size: Some(VectorKindSize::Drawn {
                count: count(value),
            }),
        })
    };
    let sizes: Vec<VectorKindSettings> = vec![
        drawn(VectorKind::G1Addition, 3),
        drawn(VectorKind::G1Multiplication, 5),
        drawn(VectorKind::PairingCheck, 7),
        drawn(VectorKind::G2Addition, 11),
        build_vector_kind_settings(VectorKindSettingsOverrides {
            kind: Some(VectorKind::G1MultiScalarMultiplication),
            size: Some(VectorKindSize::DrawnTerms {
                count: count(13),
                terms: build_msm_term_count(MsmTermCountConstructorParamsOverrides {
                    count: Some(19),
                }),
            }),
        }),
        build_vector_kind_settings(VectorKindSettingsOverrides {
            kind: Some(VectorKind::G2MultiScalarMultiplication),
            size: Some(VectorKindSize::DrawnTerms {
                count: count(17),
                terms: build_msm_term_count(MsmTermCountConstructorParamsOverrides {
                    count: Some(23),
                }),
            }),
        }),
        build_vector_kind_settings(VectorKindSettingsOverrides {
            kind: Some(VectorKind::DecodeRejection),
            size: Some(VectorKindSize::Enumerated),
        }),
        build_vector_kind_settings(VectorKindSettingsOverrides {
            kind: Some(VectorKind::HashToScalar),
            size: Some(VectorKindSize::DrawnMessages {
                count: count(29),
                message_length: 47,
            }),
        }),
        build_vector_kind_settings(VectorKindSettingsOverrides {
            kind: Some(VectorKind::IdentityMapping),
            size: Some(VectorKindSize::OverConfiguredInputs),
        }),
        drawn(VectorKind::Possession, 31),
        drawn(VectorKind::Challenge, 37),
        drawn(VectorKind::MintProof, 41),
        drawn(VectorKind::TransferProof, 43),
        build_vector_kind_settings(VectorKindSettingsOverrides {
            kind: Some(VectorKind::CellValues),
            size: Some(VectorKindSize::Enumerated),
        }),
    ];
    let expected_lines = |kind: &str| -> usize {
        match kind {
            "G1Addition" => 3,
            "G1Multiplication" => 5,
            "PairingCheck" => 7,
            "G2Addition" => 11,
            "G1MultiScalarMultiplication" => 13,
            "G2MultiScalarMultiplication" => 17,
            "DecodeRejection" => usize::MAX,
            "HashToScalar" => 5 * 29,
            "IdentityMapping" => 2,
            "Possession" => 31,
            "Challenge" => 2 * 37,
            "MintProof" => 41,
            "TransferProof" => 43,
            "CellValues" => 1,
            _ => panic!("an emitted kind's spelling is one the block names"),
        }
    };
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        sizes: Vec<VectorKindSettings>,
        rejection_lines: RefCell<Option<usize>>,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            *self.rejection_lines.borrow_mut() = Some(
                2 + usize::from(
                    payload.pairing_declaration.target_group_encoding
                        == TargetGroupEncodingIdentifier::Bls12381V1,
                ),
            );
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    sizes: Some(self.sizes.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let deps = build_solidity_generate_case_deps(
                                        Case {
                                            sizes: sizes.clone(),
                                            rejection_lines: RefCell::new(None),
                                        },
                                        Default::default(),
                                    );
                                    let result = run_solidity_generate_case(
                                        &deps,
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let rejection_lines = (*deps.consumer.rejection_lines.borrow())
                                        .expect("the case ran");
                                    let result = result.expect("the case chain runs clean").output;
                                    let Ok(success) = result else {
                                        panic!("emit admits the case's arrangement")
                                    };
                                    for file in &success.files {
                                        let Some(kind) = file.kind else {
                                            continue;
                                        };
                                        let text = std::fs::read_to_string(&file.path)
                                            .expect("the kind's file was written");
                                        let lines: Vec<&str> = text.lines().collect();
                                        if kind == "DecodeRejection" {
                                            assert_eq!(lines.len(), rejection_lines);
                                        } else {
                                            assert_eq!(lines.len(), expected_lines(kind));
                                        }
                                        for line in &lines {
                                            assert!(line.starts_with("0x"));
                                            let hex = &line[2..];
                                            assert!(hex.len() % 2 == 0);
                                            assert!(hex.chars().all(|character| {
                                                character.is_ascii_hexdigit()
                                                    && !character.is_ascii_uppercase()
                                            }));
                                        }
                                        assert!(text.ends_with('\n'));
                                        assert!(lines.iter().all(|line| !line.is_empty()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// each_kinds_file_holds_one_hex_line_per_record_at_its_admitted_size

/// Contract: each written line, its hex after `0x` read back into bytes,
///   decodes through the case's encoder under the description of the kind
///   that wrote it.
/// Arrange: the default `sizes`; every case the private surface names, so
///   every member of `ENCODING_CONCRETES` whose declaration carries
///   `EthereumAbiV1` runs.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: every written file's lines, read back from their hex into bytes,
///   each return `Ok` from `decode` under the kind's description, and the
///   decoded records are as many as the file's lines, for every kind written.
/// Boundary: `emit`, `decode`, and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn every_written_line_decodes_under_its_kinds_description() {
    // Arrange
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case;

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            let result = generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            );
            let group_operation = build_group_operation_vector_description(Default::default());
            let pairing_check_description =
                build_pairing_check_vector_description(Default::default());
            let rejection = build_rejection_vector_description(Default::default());
            let hash_to_scalar_description =
                build_hash_to_scalar_vector_description(Default::default());
            let identity_mapping = build_identity_mapping_vector_description(Default::default());
            let possession = build_possession_vector_description(Default::default());
            let challenge = build_challenge_vector_description(Default::default());
            let mint_proof = build_mint_proof_vector_description::<F>(Default::default());
            let transfer_proof = build_transfer_proof_vector_description::<F>(Default::default());
            let cell_values =
                build_cell_values_description(CellValuesDescriptionConstructorParamsOverrides);
            let hex_bytes = |hex: &str| -> Vec<u8> {
                (0..hex.len())
                    .step_by(2)
                    .map(|index| {
                        u8::from_str_radix(&hex[index..index + 2], 16)
                            .expect("every written line is hex")
                    })
                    .collect()
            };
            if let Ok(success) = &result {
                for file in &success.files {
                    let Some(kind) = file.kind else {
                        continue;
                    };
                    let text =
                        std::fs::read_to_string(&file.path).expect("the kind's file was written");
                    let decoded = match kind {
                        "G1Addition"
                        | "G1Multiplication"
                        | "G2Addition"
                        | "G1MultiScalarMultiplication"
                        | "G2MultiScalarMultiplication" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &group_operation,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "PairingCheck" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &pairing_check_description,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "DecodeRejection" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &rejection,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "HashToScalar" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &hash_to_scalar_description,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "IdentityMapping" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &identity_mapping,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "Possession" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &possession,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "Challenge" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &challenge,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "MintProof" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &mint_proof,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "TransferProof" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &transfer_proof,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        "CellValues" => {
                            let mut decoded = 0usize;
                            for line in text.lines() {
                                assert!(
                                    payload
                                        .decoder
                                        .decode(
                                            DecodeParams {
                                                description: &cell_values,
                                            },
                                            hex_bytes(&line[2..]).as_slice(),
                                        )
                                        .is_ok()
                                );
                                decoded += 1;
                            }
                            decoded
                        }
                        _ => panic!("an emitted kind's spelling is one the block names"),
                    };
                    assert_eq!(decoded, text.lines().count());
                }
            }
            result
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let result = run_solidity_generate_case(
                                        &build_solidity_generate_case_deps(
                                            Case,
                                            Default::default(),
                                        ),
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(result.is_ok());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// every_written_line_decodes_under_its_kinds_description

/// Contract: the constants library opens with the configured license,
///   compiler version, and the configured constants library name and holds
///   the delivery proof declaration's challenge tag.
/// Arrange: `license` and `compiler_version` each built with a value other
///   than its builder default and `constants_library`'s `library_name` other
///   than `Constants`; every case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`; the constants library, read from
///   the root, the generated directory's segments, and the configured
///   constants file name, begins with `// SPDX-License-Identifier: ` and the
///   configured license, `\npragma solidity ` and the configured version,
///   `;\n\nlibrary ` and the configured name, and ` {\n`, and holds the line
///   `    bytes internal constant CHALLENGE_TAG = hex"` followed by the
///   lowercase hex of the declaration's `challenge_tag` and `";`.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn the_constants_library_opens_with_the_configured_license_version_and_name_and_holds_the_tag_entries()
 {
    // Arrange
    let license = build_spdx_license_identifier(SpdxLicenseIdentifierConstructorParamsOverrides {
        text: Some("Apache-2.0".to_string()),
    });
    let compiler_version = build_solidity_compiler_version(SolidityCompilerVersionOverrides {
        major: Some(0),
        minor: Some(9),
        patch: Some(1),
    });
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        license: Some(license.clone()),
        compiler_version: Some(compiler_version),
        constants_library: Some(build_solidity_library_names(
            SolidityLibraryNamesOverrides {
                file_name: Some(build_generated_file_name(
                    GeneratedFileNameConstructorParamsOverrides {
                        text: Some("CaseConstants.sol".to_string()),
                    },
                )),
                library_name: Some(build_solidity_library_name(
                    SolidityLibraryNameConstructorParamsOverrides {
                        text: Some("CaseConstants".to_string()),
                    },
                )),
            },
        )),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
        challenge_tag: RefCell<Option<&'static [u8]>>,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            *self.challenge_tag.borrow_mut() = Some(payload.proof_declaration.challenge_tag);
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let deps = build_solidity_generate_case_deps(
                                        Case {
                                            settings: settings.clone(),
                                            challenge_tag: RefCell::new(None),
                                        },
                                        Default::default(),
                                    );
                                    let result = run_solidity_generate_case(
                                        &deps,
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let challenge_tag = (*deps.consumer.challenge_tag.borrow())
                                        .expect("the case ran");
                                    let result = result.expect("the case chain runs clean").output;
                                    let Ok(_success) = result else {
                                        panic!("emit admits the case's arrangement")
                                    };
                                    let library_path = root
                                        .join("generated")
                                        .join(settings.constants_library.file_name.as_str());
                                    let text = std::fs::read_to_string(&library_path)
                                        .expect("the constants library was written");
                                    assert!(text.starts_with(&format!(
                                    "// SPDX-License-Identifier: {}\npragma solidity {}.{}.{};\n\nlibrary {} {{\n",
                                    license.as_str(),
                                    compiler_version.major,
                                    compiler_version.minor,
                                    compiler_version.patch,
                                    settings.constants_library.library_name.as_str()
                                )));
                                    let tag_hex = challenge_tag
                                        .iter()
                                        .map(|byte| format!("{byte:02x}"))
                                        .collect::<String>();
                                    assert!(text.contains(&format!(
                                        "    bytes internal constant CHALLENGE_TAG = hex\"{}\";",
                                        tag_hex
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// the_constants_library_opens_with_the_configured_license_version_and_name_and_holds_the_tag_entries

/// Contract: the records library declares for each written kind its struct
///   with its members typed by the Ethereum ABI encoder's names for their
///   kinds, decode function, and path constant, the path constant the kind's
///   file name alone, and declares no kind not written.
/// Arrange: `records_library`'s `library_name` other than `VectorRecords`,
///   each kind's names distinct, and `generated_directory` of two distinct
///   segments; every case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`; the records library, read from the
///   generated directory at its configured records file name, holds the
///   configured header and library name, and for the possession kind
///   `    struct PossessionVector {` followed by one member line per field of
///   its description, each member's name the description's `member_names()`
///   entry and its type the name assembled in the block from the ABI table
///   for the kind the description's `FIELDS` holds at its index,
///   `    string internal constant POSSESSION_PATH = "` followed by
///   `possession.txt` and `";`, and
///   `    function decodePossession(bytes memory line) internal pure returns (PossessionVector memory) {`,
///   and holds `G2AdditionVector` only where the case's pairing declares
///   second-group arithmetic.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn the_records_library_declares_each_written_kinds_struct_decode_function_and_path() {
    // Arrange
    let abi_name = |kind: &CanonicalFieldKind| -> &'static str {
        match kind {
            CanonicalFieldKind::FixedBytes32 => "bytes32",
            CanonicalFieldKind::Unsigned16 => "uint16",
            CanonicalFieldKind::Unsigned32 => "uint32",
            CanonicalFieldKind::Unsigned64 => "uint64",
            CanonicalFieldKind::Text => "string",
            CanonicalFieldKind::Bytes => "bytes",
            CanonicalFieldKind::FixedBytes20 => "bytes20",
            CanonicalFieldKind::Unsigned256 => "uint256",
        }
    };
    let member_names = POSSESSION_VECTOR_MEMBER_NAMES;
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        generated_directory: Some(build_generated_directory(
            GeneratedDirectoryConstructorParamsOverrides {
                segments: Some(vec![
                    build_generated_file_name(GeneratedFileNameConstructorParamsOverrides {
                        text: Some("suite".to_string()),
                    }),
                    build_generated_file_name(GeneratedFileNameConstructorParamsOverrides {
                        text: Some("generated".to_string()),
                    }),
                ]),
            },
        )),
        records_library: Some(build_solidity_library_names(
            SolidityLibraryNamesOverrides {
                library_name: Some(build_solidity_library_name(
                    SolidityLibraryNameConstructorParamsOverrides {
                        text: Some("CaseRecords".to_string()),
                    },
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
        arithmetic: RefCell<Option<VerifierGroupArithmetic>>,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            *self.arithmetic.borrow_mut() = Some(payload.pairing_declaration.verifier_group_arithmetic);
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let deps = build_solidity_generate_case_deps(
                                        Case {
                                            settings: settings.clone(),
                                            arithmetic: RefCell::new(None),
                                        },
                                        Default::default(),
                                    );
                                    let result = run_solidity_generate_case(
                                        &deps,
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let arithmetic =
                                        (*deps.consumer.arithmetic.borrow()).expect("the case ran");
                                    let result = result.expect("the case chain runs clean").output;
                                    let Ok(_success) = result else {
                                        panic!("emit admits the case's arrangement")
                                    };
                                    let library_path = root
                                        .join("suite")
                                        .join("generated")
                                        .join(settings.records_library.file_name.as_str());
                                    let text = std::fs::read_to_string(&library_path)
                                        .expect("the records library was written");
                                    assert!(text.contains(&format!(
                                        "// SPDX-License-Identifier: {}\npragma solidity {}.{}.{};",
                                        settings.license.as_str(),
                                        settings.compiler_version.major,
                                        settings.compiler_version.minor,
                                        settings.compiler_version.patch,
                                    )));
                                    assert!(text.contains(&format!(
                                        "library {} {{\n",
                                        settings.records_library.library_name.as_str()
                                    )));
                                    assert!(text.contains("    struct PossessionVector {"));
                                    for (index, kind) in
                                        <PossessionVectorDescription as IEncodingContract>::FIELDS
                                            .iter()
                                            .enumerate()
                                    {
                                        assert!(text.contains(&format!(
                                            "        {} {};",
                                            abi_name(kind),
                                            member_names[index]
                                        )));
                                    }
                                    assert!(text.contains(
                                    "    string internal constant POSSESSION_PATH = \"possession.txt\";"
                                ));
                                    assert!(text.contains(
                                    "    function decodePossession(bytes memory line) internal pure returns (PossessionVector memory) {"
                                ));
                                    assert_eq!(
                                        text.contains("G2AdditionVector"),
                                        matches!(arithmetic, VerifierGroupArithmetic::BothGroups)
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// the_records_library_declares_each_written_kinds_struct_decode_function_and_path

/// Contract: `constants` returns an error → `Err(EmitErrorReturn::Solidity(
///   SolidityGenerateErrorReturn::Constants(error)))`, the error whole, before
///   any filesystem touch.
/// Arrange: `constants` overridden with a `ConstantsFn` declared in the block
///   that returns `Err(ConstantsErrorReturn::ScalarFieldOrderLength { actual: 2 })`,
///   every other handle the real function of its module; every pairing
///   concrete returning its order as 32 bytes so no selection reaches the arm;
///   every case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`;
///   `matches!(result, Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::Constants(ConstantsErrorReturn::ScalarFieldOrderLength { actual: 2 }))))`
///   and the root does not exist.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn a_constants_refusal_reaches_the_caller_unchanged_and_writes_nothing() {
    // Arrange
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case;

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            fn refusing_constants<'a, P: IPairingReference, E: IEncoderAdapter>(
                _deps: &ConstantsDeps<'a, P, E>,
                _params: ConstantsParams,
                _payload: ConstantsPayload<'_>,
            ) -> ConstantsReturn {
                Err(ConstantsErrorReturn::ScalarFieldOrderLength { actual: 2 })
            }

            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    render: Some(render),
                    constants: Some(refusing_constants),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let result = run_solidity_generate_case(
                                        &build_solidity_generate_case_deps(
                                            Case,
                                            Default::default(),
                                        ),
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                        result,
                                        Err(EmitErrorReturn::Solidity(
                                            SolidityGenerateErrorReturn::Constants(
                                                ConstantsErrorReturn::ScalarFieldOrderLength {
                                                    actual: 2
                                                }
                                            )
                                        ))
                                    ));
                                    assert!(!root.exists());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_constants_refusal_reaches_the_caller_unchanged_and_writes_nothing

/// Contract: the hash-to-scalar refusal inside `mapping_vectors` →
///   `Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::MappingVectors(
///   MappingVectorsErrorReturn::HashToScalar(error))))`, the error whole,
///   before any filesystem touch.
/// Arrange: the hash-to-scalar adapter's selection overridden to
///   `HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::SamplingRefused)`,
///   which differs from the builder's default of the declared selection, every
///   other selection real; every case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`; the return matches
///   `Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::MappingVectors(MappingVectorsErrorReturn::HashToScalar(HashToScalarErrorReturn::Sampling(SampleUniformScalarErrorReturn::WrongLength { expected, actual })))))`
///   with `expected` the case scalar's `UNIFORM_BYTES_LENGTH` and `actual` the
///   length the hash-to-scalar family declares for `SamplingRefused`, and the
///   root does not exist.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem, the operating system's generator, and the
///   hash-to-scalar family's mock concrete under `SamplingRefused`.
#[test]
fn a_mapping_vectors_refusal_reaches_the_caller_unchanged_and_writes_nothing() {
    // Arrange
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case;

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            let result = generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            );
            if let Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::MappingVectors(
                MappingVectorsErrorReturn::HashToScalar(HashToScalarErrorReturn::Sampling(
                    SampleUniformScalarErrorReturn::WrongLength { expected, actual },
                )),
            ))) = &result
            {
                assert_eq!(
                    *expected,
                    <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH
                );
                assert_eq!(*actual, 0);
            }
            result
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let _ = hash_to_scalar_concrete;
                                    let result = run_solidity_generate_case(
                                    &build_solidity_generate_case_deps(Case, Default::default()),
                                    build_solidity_generate_case_params(
                                        SolidityGenerateCaseParamsOverrides {
                                            pairing: Some(build_create_pairing_params(
                                                CreatePairingParamsOverrides {
                                                    concrete: Some(*pairing_concrete),
                                                    ..Default::default()
                                                },
                                            )),
                                            hash_to_scalar: Some(
                                                build_create_hash_to_scalar_params(
                                                    CreateHashToScalarParamsOverrides {
                                                        concrete: Some(HashToScalarConcrete::Mock(
                                                            MockIHashToScalarAdapterFailureMode::SamplingRefused,
                                                        )),
                                                    },
                                                ),
                                            ),
                                            encoding: Some(build_create_encoding_params(
                                                CreateEncodingParamsOverrides {
                                                    selection: Some(*encoding_concrete),
                                                },
                                            )),
                                            chain_forms: Some(
                                                build_solidity_chain_forms_case_params(
                                                    SolidityChainFormsCaseParamsOverrides {
                                                        concrete: Some(*forms_concrete),
                                                        identifier: Some(
                                                            ChainFormsIdentifier::EvmV1,
                                                        ),
                                                    },
                                                ),
                                            ),
                                            kem: Some(kem_case),
                                            key_agreement: Some(
                                                build_create_key_agreement_params(
                                                    CreateKeyAgreementParamsOverrides {
                                                        concrete: Some(*key_agreement_concrete),
                                                    },
                                                ),
                                            ),
                                            delivery_proof: Some(
                                                build_create_delivery_proof_params(
                                                    CreateDeliveryProofParamsOverrides {
                                                        concrete: Some(*proof_concrete),
                                                        ..Default::default()
                                                    },
                                                ),
                                            ),
                                            random_source: Some(
                                                build_create_random_source_params(
                                                    CreateRandomSourceParamsOverrides {
                                                        kind: Some(*random_source_kind),
                                                    },
                                                ),
                                            ),
                                        },
                                    ),
                                    build_solidity_generate_case_payload(
                                        canonicals,
                                        roots,
                                        Default::default(),
                                    ),
                                );
                                    assert!(result.is_ok());

                                    // Assert
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                    result,
                                    Err(EmitErrorReturn::Solidity(
                                        SolidityGenerateErrorReturn::MappingVectors(
                                            MappingVectorsErrorReturn::HashToScalar(
                                                HashToScalarErrorReturn::Sampling(
                                                    SampleUniformScalarErrorReturn::WrongLength { .. }
                                                )
                                            )
                                        )
                                    ))
                                ));
                                    assert!(!root.exists());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_mapping_vectors_refusal_reaches_the_caller_unchanged_and_writes_nothing

/// Contract: a struct name configured for two emitted kinds →
///   `Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::Declarations(
///   error)))`, the error whole, before any filesystem touch.
/// Arrange: `settings.kinds` with the first two emitted kinds' names equal in
///   the struct name and distinct in every other name, each entry through
///   `build_solidity_vector_kind_settings`; every case the private surface
///   names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`;
///   `matches!(result, Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::Declarations(SolidityRecordDeclarationsTryNewErrorReturn::DuplicateStructName { first_index: 0, duplicate_index: 1 }))))`
///   and the root does not exist.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn a_repeated_struct_name_is_refused_with_its_indexes_and_writes_nothing() {
    // Arrange
    let mut settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let shared = build_solidity_type_name(SolidityTypeNameConstructorParamsOverrides {
        text: Some("SharedVector".to_string()),
    });
    settings.kinds[0].names.struct_name = shared.clone();
    settings.kinds[1].names.struct_name = shared;
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let result = run_solidity_generate_case(
                                        &build_solidity_generate_case_deps(
                                            Case {
                                                settings: settings.clone(),
                                            },
                                            Default::default(),
                                        ),
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                    result,
                                    Err(EmitErrorReturn::Solidity(
                                        SolidityGenerateErrorReturn::Declarations(
                                            SolidityRecordDeclarationsTryNewErrorReturn::DuplicateStructName {
                                                first_index: 0,
                                                duplicate_index: 1
                                            }
                                        )
                                    ))
                                ));
                                    assert!(!root.exists());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_repeated_struct_name_is_refused_with_its_indexes_and_writes_nothing

/// Contract: a decode function name configured for two emitted kinds →
///   `Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::Declarations(
///   error)))`, the error whole, before any filesystem touch.
/// Arrange: the first two emitted kinds' names equal in the decode function
///   name and distinct in every other name; every case the private surface
///   names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`;
///   `matches!` against `DuplicateDecodeFunctionName { first_index: 0,
///   duplicate_index: 1 }` inside `Err(EmitErrorReturn::Solidity(
///   SolidityGenerateErrorReturn::Declarations(…)))` and the root does not
///   exist.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn a_repeated_decode_function_name_is_refused_with_its_indexes_and_writes_nothing() {
    // Arrange
    let mut settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let shared = build_solidity_member_name(SolidityMemberNameConstructorParamsOverrides {
        text: Some("decodeShared".to_string()),
    });
    settings.kinds[0].names.decode_function_name = shared.clone();
    settings.kinds[1].names.decode_function_name = shared;
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let result = run_solidity_generate_case(
                                        &build_solidity_generate_case_deps(
                                            Case {
                                                settings: settings.clone(),
                                            },
                                            Default::default(),
                                        ),
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                    result,
                                    Err(EmitErrorReturn::Solidity(
                                        SolidityGenerateErrorReturn::Declarations(
                                            SolidityRecordDeclarationsTryNewErrorReturn::DuplicateDecodeFunctionName {
                                                first_index: 0,
                                                duplicate_index: 1
                                            }
                                        )
                                    ))
                                ));
                                    assert!(!root.exists());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_repeated_decode_function_name_is_refused_with_its_indexes_and_writes_nothing

/// Contract: a path constant name configured for two emitted kinds →
///   `Err(EmitErrorReturn::Solidity(SolidityGenerateErrorReturn::Declarations(
///   error)))`, the error whole, before any filesystem touch.
/// Arrange: the first two emitted kinds' names equal in the path constant
///   name and distinct in every other name; every case the private surface
///   names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`;
///   `matches!` against `DuplicatePathConstantName { first_index: 0,
///   duplicate_index: 1 }` inside `Err(EmitErrorReturn::Solidity(
///   SolidityGenerateErrorReturn::Declarations(…)))` and the root does not
///   exist.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn a_repeated_path_constant_name_is_refused_with_its_indexes_and_writes_nothing() {
    // Arrange
    let mut settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let shared = build_solidity_constant_name(SolidityConstantNameConstructorParamsOverrides {
        text: Some("SHARED_PATH".to_string()),
    });
    settings.kinds[0].names.path_constant_name = shared.clone();
    settings.kinds[1].names.path_constant_name = shared;
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let result = run_solidity_generate_case(
                                        &build_solidity_generate_case_deps(
                                            Case {
                                                settings: settings.clone(),
                                            },
                                            Default::default(),
                                        ),
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                    result,
                                    Err(EmitErrorReturn::Solidity(
                                        SolidityGenerateErrorReturn::Declarations(
                                            SolidityRecordDeclarationsTryNewErrorReturn::DuplicatePathConstantName {
                                                first_index: 0,
                                                duplicate_index: 1
                                            }
                                        )
                                    ))
                                ));
                                    assert!(!root.exists());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_repeated_path_constant_name_is_refused_with_its_indexes_and_writes_nothing

/// Contract: the struct name's duplicate is refused where the decode function
///   name repeats as well → `Err(EmitErrorReturn::Solidity(
///   SolidityGenerateErrorReturn::Declarations(error)))`, the error whole,
///   before any filesystem touch.
/// Arrange: the first two emitted kinds' names equal in both the struct name
///   and the decode function name and distinct in every other name; every
///   case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`;
///   `matches!` against `DuplicateStructName { first_index: 0,
///   duplicate_index: 1 }` inside `Err(EmitErrorReturn::Solidity(
///   SolidityGenerateErrorReturn::Declarations(…)))` and the root does not
///   exist.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn a_repeated_struct_name_is_refused_before_a_repeated_decode_function_name() {
    // Arrange
    let mut settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let shared_struct = build_solidity_type_name(SolidityTypeNameConstructorParamsOverrides {
        text: Some("SharedVector".to_string()),
    });
    let shared_decode = build_solidity_member_name(SolidityMemberNameConstructorParamsOverrides {
        text: Some("decodeShared".to_string()),
    });
    settings.kinds[0].names.struct_name = shared_struct.clone();
    settings.kinds[1].names.struct_name = shared_struct;
    settings.kinds[0].names.decode_function_name = shared_decode.clone();
    settings.kinds[1].names.decode_function_name = shared_decode;
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let result = run_solidity_generate_case(
                                        &build_solidity_generate_case_deps(
                                            Case {
                                                settings: settings.clone(),
                                            },
                                            Default::default(),
                                        ),
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                    result,
                                    Err(EmitErrorReturn::Solidity(
                                        SolidityGenerateErrorReturn::Declarations(
                                            SolidityRecordDeclarationsTryNewErrorReturn::DuplicateStructName {
                                                first_index: 0,
                                                duplicate_index: 1
                                            }
                                        )
                                    ))
                                ));
                                    assert!(!root.exists());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_repeated_struct_name_is_refused_before_a_repeated_decode_function_name

/// Contract: a failure of `create_dir_all` → `Err(EmitErrorReturn::Solidity(
///   SolidityGenerateErrorReturn::CreateDirectory { path, error }))`, carrying
///   the path and the filesystem's error.
/// Arrange: a regular file written at the root by `std::fs::write` after the
///   root's removal; every case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`;
///   `matches!` with `path` equal to the root joined with the generated
///   directory's segments and the cell directory's two segments, and `error`
///   equal in `kind()`, `raw_os_error()`, and `to_string()` to the error the
///   block obtains by calling `std::fs::create_dir_all` over that path after
///   `emit`.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn a_root_that_is_a_file_refuses_directory_creation_with_its_path() {
    // Arrange
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    std::fs::write(&root, b"not a directory").expect("the root file is written");
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }

    struct Case {
        settings: SolidityGenerateSettings,
        cell: RefCell<Option<(&'static str, &'static str)>>,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            *self.cell.borrow_mut() = Some((
                payload.pairing_declaration.concrete.name(),
                payload.encoding_declaration.concrete.name(),
            ));
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let deps = build_solidity_generate_case_deps(
                                        Case {
                                            settings: settings.clone(),
                                            cell: RefCell::new(None),
                                        },
                                        Default::default(),
                                    );
                                    let result = run_solidity_generate_case(
                                        &deps,
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let (concrete_name, encoding_name) =
                                        (*deps.consumer.cell.borrow()).expect("the case ran");
                                    let expected = root
                                        .join("generated")
                                        .join(concrete_name)
                                        .join(encoding_name);
                                    let probe = std::fs::create_dir_all(&expected).expect_err(
                                        "a regular file at the root refuses directory creation",
                                    );
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                        result,
                                        Err(EmitErrorReturn::Solidity(
                                            SolidityGenerateErrorReturn::CreateDirectory {
                                                ref path,
                                                ref error
                                            }
                                        )) if *path == expected
                                            && error.kind() == probe.kind()
                                            && error.raw_os_error() == probe.raw_os_error()
                                            && error.to_string() == probe.to_string()
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_root_that_is_a_file_refuses_directory_creation_with_its_path

/// Contract: a failure of `std::fs::write` → `Err(EmitErrorReturn::Solidity(
///   SolidityGenerateErrorReturn::WriteFile { path, error }))`, carrying the
///   path and the filesystem's error.
/// Arrange: a directory created by `std::fs::create_dir_all` at the first
///   emitted kind's file path; every case the private surface names.
/// Act:    `emit` in the case consumer's method, once per case.
/// Assert: the runner's return `is_ok()`;
///   `matches!` with `path` equal to that file path and `error` equal in
///   `kind()`, `raw_os_error()`, and `to_string()` to the error the block
///   obtains by calling `std::fs::write` over it after `emit`, and the
///   constants library's file does not exist.
/// Boundary: `emit` and the real chain the private surface names.
/// Mocked:   the filesystem and the operating system's generator, running real.
#[test]
fn a_directory_at_a_kinds_file_path_refuses_the_write_with_its_path() {
    // Arrange
    let settings = build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
        foundry_root: Some(build_solidity_generate_root()),
        ..Default::default()
    });
    let root = settings.foundry_root.clone();
    let _ = std::fs::remove_dir_all(&root);
    let canonicals: &[&[u8]] = &[b"pkg@1.0.0#7".as_slice(), b"pkg@1.0.0#8".as_slice()];
    let root_alpha = build_root(Default::default());
    let root_beta = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: &[&Root] = &[&root_alpha, &root_beta];
    let keccak_selections: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            )
            .expect("every declared hash-to-scalar concrete has a declaration")
            .declaration
            .identifier
                == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let abi_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("every declared encoding concrete has a declaration")
            .declaration
            .identifier
                == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let mut kem_cases: Vec<CreateKemParams> = Vec::new();
    for kem_concrete in KEM_CONCRETES.iter().copied() {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: kem_concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            kem_cases.push(build_create_kem_params(CreateKemParamsOverrides {
                concrete: Some(kem_concrete),
                scope: Some(*scope),
            }));
        }
    }
    let first_file_name = settings.kinds[0].names.file_name.as_str().to_owned();

    struct Case {
        settings: SolidityGenerateSettings,
    }

    impl ISolidityGenerateCaseConsumer for Case {
        type Output = EmitReturn;

        fn consume_solidity_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeSolidityGenerateCaseParams,
            payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let mint =
                build_delivery_context::<F, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default());
            let transfer = build_delivery_context::<F, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let generate = build_solidity_generate(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.generate_declaration,
                payload.pairing_declaration,
                payload.encoding_declaration,
                payload.chain_forms_declaration,
                payload.kem_declaration,
                payload.key_agreement_declaration,
                payload.proof_declaration,
                SolidityGenerateConstructorParamsOverrides {
                    settings: Some(self.settings.clone()),
                    render: Some(render),
                    constants: Some(constants::<P, E, F>),
                    group_vectors: Some(group_vectors),
                    rejection_vectors: Some(rejection_vectors),
                    mapping_vectors: Some(mapping_vectors),
                    possession_vectors: Some(possession_vectors),
                    challenge_vectors: Some(challenge_vectors),
                    proof_vectors: Some(proof_vectors),
                    ..Default::default()
                },
            );
            generate.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    &mint,
                    &transfer,
                    &payload.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(payload.identities[0]),
                    },
                ),
            )
        }
    }

    // Act
    for random_source_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar_concrete in &keccak_selections {
                for encoding_concrete in &abi_selections {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_case in kem_cases.iter().copied() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    let concrete_name = pairing_concrete.name();
                                    let encoding_name = encoding_concrete.name();
                                    let file_path = root
                                        .join("generated")
                                        .join(concrete_name)
                                        .join(encoding_name)
                                        .join(&first_file_name);
                                    std::fs::create_dir_all(&file_path)
                                        .expect("a directory occupies the first kind's file path");
                                    let result = run_solidity_generate_case(
                                        &build_solidity_generate_case_deps(
                                            Case {
                                                settings: settings.clone(),
                                            },
                                            Default::default(),
                                        ),
                                        build_solidity_generate_case_params(
                                            SolidityGenerateCaseParamsOverrides {
                                                pairing: Some(build_create_pairing_params(
                                                    CreatePairingParamsOverrides {
                                                        concrete: Some(*pairing_concrete),
                                                        ..Default::default()
                                                    },
                                                )),
                                                hash_to_scalar: Some(
                                                    build_create_hash_to_scalar_params(
                                                        CreateHashToScalarParamsOverrides {
                                                            concrete: Some(
                                                                *hash_to_scalar_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                encoding: Some(build_create_encoding_params(
                                                    CreateEncodingParamsOverrides {
                                                        selection: Some(*encoding_concrete),
                                                    },
                                                )),
                                                chain_forms: Some(
                                                    build_solidity_chain_forms_case_params(
                                                        SolidityChainFormsCaseParamsOverrides {
                                                            concrete: Some(*forms_concrete),
                                                            identifier: Some(
                                                                ChainFormsIdentifier::EvmV1,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                kem: Some(kem_case),
                                                key_agreement: Some(
                                                    build_create_key_agreement_params(
                                                        CreateKeyAgreementParamsOverrides {
                                                            concrete: Some(
                                                                *key_agreement_concrete,
                                                            ),
                                                        },
                                                    ),
                                                ),
                                                delivery_proof: Some(
                                                    build_create_delivery_proof_params(
                                                        CreateDeliveryProofParamsOverrides {
                                                            concrete: Some(*proof_concrete),
                                                            ..Default::default()
                                                        },
                                                    ),
                                                ),
                                                random_source: Some(
                                                    build_create_random_source_params(
                                                        CreateRandomSourceParamsOverrides {
                                                            kind: Some(*random_source_kind),
                                                        },
                                                    ),
                                                ),
                                            },
                                        ),
                                        build_solidity_generate_case_payload(
                                            canonicals,
                                            roots,
                                            Default::default(),
                                        ),
                                    );
                                    assert!(result.is_ok());

                                    // Assert
                                    let probe = std::fs::write(&file_path, b"")
                                        .expect_err("a directory refuses the write");
                                    let result = result.expect("the case chain runs clean").output;
                                    assert!(matches!(
                                        result,
                                        Err(EmitErrorReturn::Solidity(
                                            SolidityGenerateErrorReturn::WriteFile {
                                                ref path,
                                                ref error
                                            }
                                        )) if *path == file_path
                                            && error.kind() == probe.kind()
                                            && error.raw_os_error() == probe.raw_os_error()
                                            && error.to_string() == probe.to_string()
                                    ));
                                    let constants_path = root
                                        .join("generated")
                                        .join(settings.constants_library.file_name.as_str());
                                    assert!(!constants_path.exists());
                                    let _ = std::fs::remove_dir_all(&root);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
// a_directory_at_a_kinds_file_path_refuses_the_write_with_its_path
