#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use chain_forms::{CHAIN_FORMS_CONCRETES, IChainForms, lookup_chain_forms_declaration};
use encoding::{
    CreateEncodingParams, ENCODING_CONCRETES, IDecoderAdapter, IEncoderAdapter,
    lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementParamsOverrides, DECLARED_KEY_AGREEMENT_SELECTIONS, IKeyAgreementAdapter,
    build_create_key_agreement_params, lookup_envelope_declaration,
};
use hash_to_scalar::{CreateHashToScalarParams, HASH_TO_SCALAR_CONCRETES};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{DECLARED_KEM_SELECTIONS, ICredentialKemAdapter, lookup_kem_declaration};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    build_create_pairing_params, lookup_pairing_declaration,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT,
    DELIVERY_PURPOSE_TRANSFER, DeliveryContext, IDeliveryProofAdapter, MintPurpose,
    TransferPurpose, build_create_delivery_proof_params, build_delivery_context,
    lookup_proof_declaration,
};
use random::{
    CreateRandomSourceParamsOverrides, RANDOM_SOURCE_KINDS, build_create_random_source_params,
};

use super::super::admit_generate_composition::provides::{
    AdmitGenerateCompositionDepsOverrides, admit_generate_composition,
    build_admit_generate_composition_deps,
};
use super::super::lookup_generate_declaration::provides::lookup_generate_declaration;
use super::create_generate;
use super::interface::{
    ConsumeCreateGenerateCaseParams, ConsumeCreateGenerateCasePayload, ConsumeGenerateParams,
    ConsumeGeneratePayload, CreateGenerateParams, CreateGenerateReturn, EmitErrorReturn,
    EmitReturn, GENERATE_CONCRETES, GenerateSelection, ICreateGenerateCaseConsumer,
    IGenerateAdapter, IGenerateConsumer, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode,
};
use super::mock::{
    CreateGenerateCaseParamsOverrides, CreateGenerateChainFormsCaseParamsOverrides,
    CreateGenerateDepsOverrides, CreateGenerateParamsOverrides, EmitPayloadOverrides,
    GenerateConcreteOverrides, GenerateKindConfigurationsOverrides,
    build_create_generate_case_deps, build_create_generate_case_params,
    build_create_generate_case_payload, build_create_generate_chain_forms_case_params,
    build_create_generate_deps, build_create_generate_params, build_create_generate_payload,
    build_emit_params, build_emit_payload, build_generate_concrete,
    build_generate_kind_configurations, run_create_generate_case,
};
use crate::delivery::provides::AdmittedKemIdentity;

/// Contract: `emit` on the adapter `create_generate` hands the consumer for a
///   member of `GENERATE_CONCRETES`, and for the mock selection, returns `Ok`
///   whose `files` names no path twice and holds at least as many paths as
///   the declaration the consumer reads from `ConsumeGeneratePayload` has
///   kinds whose `requires_second_group_arithmetic` is `false`.
/// Arrange: every member of `GENERATE_CONCRETES` crossed with every member of
///   `PAIRING_CONCRETES` and each scope of `KEM_CONCRETES`, over the first
///   declared encoding and chain-forms selections the concrete's declaration
///   admits and each member of `RANDOM_SOURCE_KINDS` in turn, and the mock
///   selection under `NoFailure`; the payload two distinct canonicals and two
///   distinct roots so the case's KEM scope composes two admitted identities
///   either way.
/// Act:    `emit` on the adapter the consumer receives, run once per case by
///   `run_create_generate_case`.
/// Assert: in place inside the inner consumer — every path unique by
///   `assert_eq!` on the set length, and `files` at least as many as the
///   ungated kinds by `assert!`; `result`'s `output` equals `Ok(())` per case.
/// Boundary: `create_generate`, the selected concrete's `try_new`, `emit`,
///   and the functions `emit` runs, each real; the filesystem a directory
///   beneath the operating system's temporary directory and the operating
///   system's generator the outer edges.
/// Mocked: nothing on the chain; the family's mock concrete as the mock
///   selection, which runs no filesystem.
#[test]
fn emit_returns_a_distinct_path_for_every_kind_the_declaration_does_not_gate() {
    // Arrange
    struct EmitConsumer<'a, F: IChainForms> {
        mint: &'a DeliveryContext<F, MintPurpose>,
        transfer: &'a DeliveryContext<F, TransferPurpose>,
        identities: &'a [AdmittedKemIdentity<'a>],
    }

    impl<'a, F: IChainForms> IGenerateConsumer<F> for EmitConsumer<'a, F> {
        type Output = ();

        fn consume_generate<G: IGenerateAdapter<Forms = F>>(
            &self,
            _params: ConsumeGenerateParams,
            payload: ConsumeGeneratePayload<G>,
        ) -> Self::Output {
            let result = payload.adapter.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    self.mint,
                    self.transfer,
                    self.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(self.identities[0]),
                    },
                ),
            );
            let success = result.unwrap();
            let ungated = payload
                .declaration
                .kinds
                .iter()
                .filter(|declaration| !declaration.requires_second_group_arithmetic)
                .count();
            assert!(success.files.len() >= ungated);
            let paths: Vec<_> = success.files.iter().map(|file| &file.path).collect();
            let unique: HashSet<_> = paths.iter().collect();
            assert_eq!(unique.len(), paths.len());
        }
    }

    struct Consumer {
        params: CreateGenerateParams,
    }

    impl ICreateGenerateCaseConsumer for Consumer {
        type Output = CreateGenerateReturn<()>;

        fn consume_create_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeCreateGenerateCaseParams,
            payload: ConsumeCreateGenerateCasePayload<'_, P, E, K, A, D>,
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
            create_generate(
                &build_create_generate_deps(
                    payload.pairing,
                    payload.pairing_declaration.concrete,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.encoding_declaration.concrete,
                    payload.random,
                    payload.kem,
                    payload.kem_declaration.concrete,
                    payload.key_agreement,
                    payload.key_agreement_declaration.concrete,
                    payload.delivery_proof,
                    payload.proof_declaration.concrete,
                    payload.chain_forms_declaration.concrete,
                    EmitConsumer {
                        mint: &mint,
                        transfer: &transfer,
                        identities: &payload.identities,
                    },
                    CreateGenerateDepsOverrides {
                        lookup_generate_declaration: Some(lookup_generate_declaration),
                        lookup_pairing_declaration: Some(lookup_pairing_declaration),
                        lookup_encoding_declaration: Some(lookup_encoding_declaration),
                        lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                        lookup_kem_declaration: Some(lookup_kem_declaration),
                        lookup_envelope_declaration: Some(lookup_envelope_declaration),
                        lookup_proof_declaration: Some(lookup_proof_declaration),
                        admit_generate_composition: Some(admit_generate_composition),
                        admit_generate_composition_deps: Some(
                            build_admit_generate_composition_deps(
                                AdmitGenerateCompositionDepsOverrides {
                                    lookup_generate_declaration: Some(lookup_generate_declaration),
                                },
                            ),
                        ),
                    },
                ),
                self.params.clone(),
                build_create_generate_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];

    for kind in GENERATE_CONCRETES {
        for pairing in PAIRING_CONCRETES {
            for kem in DECLARED_KEM_SELECTIONS {
                for random_source in RANDOM_SOURCE_KINDS {
                    let consumer = Consumer {
                        params: build_create_generate_params(CreateGenerateParamsOverrides {
                            concrete: Some(build_generate_concrete(
                                *kind,
                                GenerateConcreteOverrides,
                            )),
                            kinds: Some(build_generate_kind_configurations(
                                *kind,
                                GenerateKindConfigurationsOverrides,
                            )),
                            ..Default::default()
                        }),
                    };
                    let case_params =
                        build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
                            pairing: Some(build_create_pairing_params(
                                CreatePairingParamsOverrides {
                                    concrete: Some(*pairing),
                                    ..Default::default()
                                },
                            )),
                            encoding: Some(CreateEncodingParams {
                                selection: ENCODING_CONCRETES[0],
                            }),
                            chain_forms: Some(build_create_generate_chain_forms_case_params(
                                CreateGenerateChainFormsCaseParamsOverrides {
                                    concrete: Some(CHAIN_FORMS_CONCRETES[0]),
                                    ..Default::default()
                                },
                            )),
                            kem: Some(*kem),
                            random_source: Some(build_create_random_source_params(
                                CreateRandomSourceParamsOverrides {
                                    kind: Some(*random_source),
                                },
                            )),
                            ..Default::default()
                        });
                    // Act
                    let result = run_create_generate_case(
                        &build_create_generate_case_deps(consumer, Default::default()),
                        case_params,
                        build_create_generate_case_payload(&canonicals, &roots, Default::default()),
                    );
                    // Assert
                    assert_eq!(result.unwrap().output.map(|s| s.output), Ok(()));
                }
            }
        }
    }
    for pairing in PAIRING_CONCRETES {
        for kem in DECLARED_KEM_SELECTIONS {
            for random_source in RANDOM_SOURCE_KINDS {
                let consumer = Consumer {
                    params: build_create_generate_params(CreateGenerateParamsOverrides {
                        concrete: Some(GenerateSelection::Mock(
                            MockIGenerateAdapterFailureMode::NoFailure,
                        )),
                        ..Default::default()
                    }),
                };
                let case_params =
                    build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
                        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                            concrete: Some(*pairing),
                            ..Default::default()
                        })),
                        encoding: Some(CreateEncodingParams {
                            selection: ENCODING_CONCRETES[0],
                        }),
                        chain_forms: Some(build_create_generate_chain_forms_case_params(
                            CreateGenerateChainFormsCaseParamsOverrides {
                                concrete: Some(CHAIN_FORMS_CONCRETES[0]),
                                ..Default::default()
                            },
                        )),
                        kem: Some(*kem),
                        random_source: Some(build_create_random_source_params(
                            CreateRandomSourceParamsOverrides {
                                kind: Some(*random_source),
                            },
                        )),
                        ..Default::default()
                    });
                // Act
                let result = run_create_generate_case(
                    &build_create_generate_case_deps(consumer, Default::default()),
                    case_params,
                    build_create_generate_case_payload(&canonicals, &roots, Default::default()),
                );
                // Assert
                assert_eq!(result.unwrap().output.map(|s| s.output), Ok(()));
            }
        }
    }
}
// emit_returns_a_distinct_path_for_every_kind_the_declaration_does_not_gate

/// Contract: `emit` on the adapter `create_generate` hands the consumer for
///   the selection `GenerateSelection::Mock(MockIGenerateAdapterFailureMode::
///   WriteRefused)` returns `Err(EmitErrorReturn::Mock(
///   MockIGenerateAdapterEmitErrorReturn::WriteRefused))`.
/// Arrange: the mock selection under `WriteRefused` crossed with every member
///   of `PAIRING_CONCRETES`, of `HASH_TO_SCALAR_CONCRETES`, of the scopes of
///   `KEM_CONCRETES`, of `KEY_AGREEMENT_CONCRETES`, and of
///   `DELIVERY_PROOF_CONCRETES`, and each member of `RANDOM_SOURCE_KINDS` in
///   turn, over the first declared encoding and chain-forms selections the
///   mock concrete's declaration admits.
/// Act:    `emit` on the adapter the consumer receives, run once per case by
///   `run_create_generate_case`.
/// Assert: `result`'s `output` matches `Ok(Err(EmitErrorReturn::Mock(
///   MockIGenerateAdapterEmitErrorReturn::WriteRefused)))` per case.
/// Boundary: `create_generate`, the mock concrete's `try_new`, and `emit`.
/// Mocked: the family's mock concrete under its failure mode, the declared
///   set unable to reach it.
#[test]
fn a_refused_write_returns_the_mock_concretes_own_error() {
    // Arrange
    struct EmitConsumer<'a, F: IChainForms> {
        mint: &'a DeliveryContext<F, MintPurpose>,
        transfer: &'a DeliveryContext<F, TransferPurpose>,
        identities: &'a [AdmittedKemIdentity<'a>],
    }

    impl<'a, F: IChainForms> IGenerateConsumer<F> for EmitConsumer<'a, F> {
        type Output = EmitReturn;

        fn consume_generate<G: IGenerateAdapter<Forms = F>>(
            &self,
            _params: ConsumeGenerateParams,
            payload: ConsumeGeneratePayload<G>,
        ) -> Self::Output {
            payload.adapter.emit(
                build_emit_params(Default::default()),
                build_emit_payload(
                    self.mint,
                    self.transfer,
                    self.identities,
                    EmitPayloadOverrides {
                        proof_identity: Some(self.identities[0]),
                    },
                ),
            )
        }
    }

    struct Consumer {
        params: CreateGenerateParams,
    }

    impl ICreateGenerateCaseConsumer for Consumer {
        type Output = CreateGenerateReturn<EmitReturn>;

        fn consume_create_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeCreateGenerateCaseParams,
            payload: ConsumeCreateGenerateCasePayload<'_, P, E, K, A, D>,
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
            create_generate(
                &build_create_generate_deps(
                    payload.pairing,
                    payload.pairing_declaration.concrete,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.encoding_declaration.concrete,
                    payload.random,
                    payload.kem,
                    payload.kem_declaration.concrete,
                    payload.key_agreement,
                    payload.key_agreement_declaration.concrete,
                    payload.delivery_proof,
                    payload.proof_declaration.concrete,
                    payload.chain_forms_declaration.concrete,
                    EmitConsumer {
                        mint: &mint,
                        transfer: &transfer,
                        identities: &payload.identities,
                    },
                    CreateGenerateDepsOverrides {
                        lookup_generate_declaration: Some(lookup_generate_declaration),
                        lookup_pairing_declaration: Some(lookup_pairing_declaration),
                        lookup_encoding_declaration: Some(lookup_encoding_declaration),
                        lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                        lookup_kem_declaration: Some(lookup_kem_declaration),
                        lookup_envelope_declaration: Some(lookup_envelope_declaration),
                        lookup_proof_declaration: Some(lookup_proof_declaration),
                        admit_generate_composition: Some(admit_generate_composition),
                        admit_generate_composition_deps: Some(
                            build_admit_generate_composition_deps(
                                AdmitGenerateCompositionDepsOverrides {
                                    lookup_generate_declaration: Some(lookup_generate_declaration),
                                },
                            ),
                        ),
                    },
                ),
                self.params.clone(),
                build_create_generate_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];

    for pairing in PAIRING_CONCRETES {
        for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
            for kem in DECLARED_KEM_SELECTIONS {
                for key_agreement in DECLARED_KEY_AGREEMENT_SELECTIONS {
                    for delivery_proof in DELIVERY_PROOF_CONCRETES {
                        for random_source in RANDOM_SOURCE_KINDS {
                            let consumer = Consumer {
                                params: build_create_generate_params(
                                    CreateGenerateParamsOverrides {
                                        concrete: Some(GenerateSelection::Mock(
                                            MockIGenerateAdapterFailureMode::WriteRefused,
                                        )),
                                        ..Default::default()
                                    },
                                ),
                            };
                            let case_params = build_create_generate_case_params(
                                CreateGenerateCaseParamsOverrides {
                                    pairing: Some(build_create_pairing_params(
                                        CreatePairingParamsOverrides {
                                            concrete: Some(*pairing),
                                            ..Default::default()
                                        },
                                    )),
                                    hash_to_scalar: Some(CreateHashToScalarParams {
                                        concrete: *hash_to_scalar,
                                    }),
                                    encoding: Some(CreateEncodingParams {
                                        selection: ENCODING_CONCRETES[0],
                                    }),
                                    chain_forms: Some(
                                        build_create_generate_chain_forms_case_params(
                                            CreateGenerateChainFormsCaseParamsOverrides {
                                                concrete: Some(CHAIN_FORMS_CONCRETES[0]),
                                                ..Default::default()
                                            },
                                        ),
                                    ),
                                    kem: Some(*kem),
                                    key_agreement: Some(build_create_key_agreement_params(
                                        CreateKeyAgreementParamsOverrides {
                                            concrete: Some(key_agreement.concrete),
                                        },
                                    )),
                                    delivery_proof: Some(build_create_delivery_proof_params(
                                        CreateDeliveryProofParamsOverrides {
                                            concrete: Some(*delivery_proof),
                                            ..Default::default()
                                        },
                                    )),
                                    random_source: Some(build_create_random_source_params(
                                        CreateRandomSourceParamsOverrides {
                                            kind: Some(*random_source),
                                        },
                                    )),
                                    ..Default::default()
                                },
                            );
                            // Act
                            let result = run_create_generate_case(
                                &build_create_generate_case_deps(consumer, Default::default()),
                                case_params,
                                build_create_generate_case_payload(
                                    &canonicals,
                                    &roots,
                                    Default::default(),
                                ),
                            );
                            // Assert
                            assert!(matches!(
                                result.unwrap().output.map(|s| s.output),
                                Ok(Err(EmitErrorReturn::Mock(
                                    MockIGenerateAdapterEmitErrorReturn::WriteRefused
                                )))
                            ));
                        }
                    }
                }
            }
        }
    }
}
// a_refused_write_returns_the_mock_concretes_own_error
