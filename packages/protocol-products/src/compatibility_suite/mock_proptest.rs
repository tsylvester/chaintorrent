//! Multi-sample seeded `proptest` form builders for [`CompatibilityStatementProduct`] and [`ReleaseCompatibilitySetProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use crate::delivery_statements::VerifierForm;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, arb_compatibility_suite_id,
};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    Bytes64Strategy, CanonicalCodecStrategy, ChainFormsStrategy,
    CompatibilityStatementFormDescriptor, MAX_RELEASE_ADMITTED_SUITES,
    ReleaseCompatibilitySetFormDescriptor, SuiteCanonicalCodecIdentifier,
    SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
    SuiteProofConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use super::interface_error::{
    CompatibilityStatementProductStrategy, ReleaseCompatibilitySetProductStrategy,
};
use super::interface_products::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams, CompatibilityStatementView,
    PairingCollaboratorBindingView, PairingCompatibilityStatementView,
    PurePostQuantumCompatibilityStatementView, ReleaseCompatibilitySetConstructorParams,
    ReleaseCompatibilitySetProduct, ReleaseCompatibilitySetView,
};
use super::mock::suite_id_raw_bytes;

pub(super) fn arb_non_zero_bytes64() -> Bytes64Strategy {
    prop_oneof![
        Just({
            let mut min = [0_u8; BYTES64_IDENTIFIER_BYTES];
            min[BYTES64_IDENTIFIER_BYTES - 1] = 1;
            min
        }),
        Just([0xFF_u8; BYTES64_IDENTIFIER_BYTES]),
        collection::vec(any::<u8>(), BYTES64_IDENTIFIER_BYTES).prop_map(|mut raw| {
            if raw.iter().all(|&b| b == 0) {
                raw[0] = 1;
            }
            let mut arr = [0_u8; BYTES64_IDENTIFIER_BYTES];
            arr.copy_from_slice(&raw);
            arr
        }),
    ]
    .boxed()
}

fn arb_canonical_codec() -> CanonicalCodecStrategy {
    prop_oneof![
        Just(SuiteCanonicalCodecIdentifier::FieldFrame),
        Just(SuiteCanonicalCodecIdentifier::EvmAbi),
    ]
    .boxed()
}

pub(super) fn arb_pure_pq_statement_with_chain(
    chain_strategy: ChainFormsStrategy,
) -> CompatibilityStatementProductStrategy {
    let verifier_strategy = prop_oneof![
        Just(VerifierForm::Lnp22VeCat5RegimeB),
        Just(VerifierForm::Lnp22VeCat5RegimeA),
        Just(VerifierForm::Lnp22VeCat3RegimeB),
        Just(VerifierForm::Lnp22VeCat3RegimeA),
    ];
    (
        arb_compatibility_suite_id(),
        verifier_strategy,
        arb_canonical_codec(),
        chain_strategy,
    )
        .prop_map(|(suite_id, verifier_form, canonical_codec, chain_forms)| {
            let (credential_form, capability_choice, envelope_algebra) = match verifier_form {
                VerifierForm::Lnp22VeCat3RegimeB | VerifierForm::Lnp22VeCat3RegimeA => (
                    CredentialForm::C12MpCat3Asset,
                    AlgebraicCapabilityChoice::ModuleLweCat3,
                    EnvelopeAlgebraIdentifier::ModuleLweCat3,
                ),
                VerifierForm::Lnp22VeCat5RegimeB
                | VerifierForm::Lnp22VeCat5RegimeA
                | VerifierForm::SchnorrG2Direct
                | VerifierForm::SchnorrBn254G2FirstMessage
                | VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA => (
                    CredentialForm::C12MpCat5Asset,
                    AlgebraicCapabilityChoice::ModuleLweCat5,
                    EnvelopeAlgebraIdentifier::ModuleLweCat5,
                ),
            };
            CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                view: CompatibilityStatementView::PurePostQuantumLattice(
                    PurePostQuantumCompatibilityStatementView {
                        common: CompatibilityStatementCommonContext {
                            suite_id,
                            kem_construction: SuiteKemConstructionIdentifier::C12Mp,
                            credential_form,
                            identity_scope: credential_form.identity_scope(),
                            capability_choice,
                            envelope_construction:
                                SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                            envelope_algebra,
                            proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                            statement_version: verifier_form.statement_version(),
                            verifier_form,
                            payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                            kdf: SuiteKdfIdentifier::Kmac256,
                            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                            canonical_codec,
                            chain_forms,
                        },
                    },
                ),
            })
            .expect("seeded PurePostQuantumLattice statement encodes validly")
        })
        .boxed()
}

pub(super) fn arb_hybrid_statement_with_chain(
    chain_strategy: ChainFormsStrategy,
) -> CompatibilityStatementProductStrategy {
    let verifier_strategy = prop_oneof![
        Just(VerifierForm::AlternativeDConjunctiveRegimeB),
        Just(VerifierForm::AlternativeDConjunctiveRegimeA),
    ];
    (
        arb_compatibility_suite_id(),
        verifier_strategy,
        arb_canonical_codec(),
        chain_strategy,
    )
        .prop_map(|(suite_id, verifier_form, canonical_codec, chain_forms)| {
            let credential_form = CredentialForm::AlternativeDDualEntitlement;
            CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                form_descriptor: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                view: CompatibilityStatementView::HybridDualCombiner(
                    PairingCompatibilityStatementView {
                        common: CompatibilityStatementCommonContext {
                            suite_id,
                            kem_construction:
                                SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
                            credential_form,
                            identity_scope: credential_form.identity_scope(),
                            capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                            envelope_construction:
                                SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal,
                            envelope_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
                            proof_construction:
                                SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr,
                            statement_version: verifier_form.statement_version(),
                            verifier_form,
                            payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                            kdf: SuiteKdfIdentifier::Kmac256,
                            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                            canonical_codec,
                            chain_forms,
                        },
                        pairing_collaborators: PairingCollaboratorBindingView {
                            hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                            target_group_encoding:
                                SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                        },
                    },
                ),
            })
            .expect("seeded HybridDualCombiner statement encodes validly")
        })
        .boxed()
}

pub(super) fn arb_classical_statement_for_credential_forms(
    credential_forms: Vec<CredentialForm>,
) -> CompatibilityStatementProductStrategy {
    let cf_strategy = Union::new(credential_forms.into_iter().map(|cf| Just(cf).boxed())).boxed();
    let kdf_strategy = prop_oneof![
        Just(SuiteKdfIdentifier::Kmac256),
        Just(SuiteKdfIdentifier::Blake3Keyed),
    ];
    let scheme_strategy = prop_oneof![
        Just(CommitmentSchemeId::CtMerkle512_4kV1),
        Just(CommitmentSchemeId::Blake3Bao1k),
    ];
    (
        arb_compatibility_suite_id(),
        cf_strategy,
        kdf_strategy,
        scheme_strategy,
        arb_canonical_codec(),
    )
        .prop_map(
            |(suite_id, credential_form, kdf, commitment_scheme, canonical_codec)| {
                let capability_choice = credential_form.capability_choice();
                let (verifier_form, target_group_encoding) = match capability_choice {
                    AlgebraicCapabilityChoice::Bn254 => (
                        VerifierForm::SchnorrBn254G2FirstMessage,
                        SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                    ),
                    AlgebraicCapabilityChoice::Bls12_381
                    | AlgebraicCapabilityChoice::ModuleLweCat5
                    | AlgebraicCapabilityChoice::ModuleLweCat3
                    | AlgebraicCapabilityChoice::DualModuleLweBls12_381 => (
                        VerifierForm::SchnorrG2Direct,
                        SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                    ),
                };
                CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                    form_descriptor: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    view: CompatibilityStatementView::ClassicalPairingLaunch(
                        PairingCompatibilityStatementView {
                            common: CompatibilityStatementCommonContext {
                                suite_id,
                                kem_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
                                credential_form,
                                identity_scope: credential_form.identity_scope(),
                                capability_choice,
                                envelope_construction:
                                    SuiteEnvelopeConstructionIdentifier::PairingElGamal,
                                envelope_algebra: EnvelopeAlgebraIdentifier::for_credential_form(
                                    credential_form,
                                ),
                                proof_construction: SuiteProofConstructionIdentifier::SchnorrFs,
                                statement_version: verifier_form.statement_version(),
                                verifier_form,
                                payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                                kdf,
                                commitment_scheme,
                                canonical_codec,
                                chain_forms: SuiteChainFormsIdentifier::Evm,
                            },
                            pairing_collaborators: PairingCollaboratorBindingView {
                                hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                                target_group_encoding,
                            },
                        },
                    ),
                })
                .expect("seeded ClassicalPairingLaunch statement encodes validly")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`CompatibilityStatementProduct`] under `form_descriptor`.
pub fn arb_compatibility_statement_product_for_form(
    form_descriptor: CompatibilityStatementFormDescriptor,
) -> CompatibilityStatementProductStrategy {
    let any_chain = prop_oneof![
        Just(SuiteChainFormsIdentifier::Evm),
        Just(SuiteChainFormsIdentifier::ChainPq),
    ]
    .boxed();
    match form_descriptor {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            arb_pure_pq_statement_with_chain(any_chain)
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner => {
            arb_hybrid_statement_with_chain(any_chain)
        }
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            arb_classical_statement_for_credential_forms(vec![
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ])
        }
    }
}

/// Multi-sample seeded `proptest` form builder spanning all `3` closed [`CompatibilityStatementFormDescriptor`] variants.
pub fn arb_compatibility_statement_product() -> CompatibilityStatementProductStrategy {
    Union::new(
        CompatibilityStatementFormDescriptor::ALL
            .into_iter()
            .map(arb_compatibility_statement_product_for_form),
    )
    .boxed()
}

fn restamp_statement_suite_id(
    statement: &CompatibilityStatementProduct,
    new_suite_id: CompatibilitySuiteId,
) -> CompatibilityStatementProduct {
    let mut view = statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: statement.form_descriptor(),
        })
        .expect("seeded statement decodes cleanly");
    match &mut view {
        CompatibilityStatementView::PurePostQuantumLattice(inner) => {
            inner.common.suite_id = new_suite_id;
        }
        CompatibilityStatementView::HybridDualCombiner(inner)
        | CompatibilityStatementView::ClassicalPairingLaunch(inner) => {
            inner.common.suite_id = new_suite_id;
        }
    }
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: statement.form_descriptor(),
        view,
    })
    .expect("restamped CompatibilityStatementProduct encodes validly")
}

fn distinct_sorted_suite_ids(count: usize, seed_byte: u8) -> Vec<CompatibilitySuiteId> {
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let idx_u16 = u16::try_from(idx + 1).expect("suite index fits in u16");
        let mut bytes = [seed_byte.max(1); BYTES64_IDENTIFIER_BYTES];
        let [hi, lo] = idx_u16.to_be_bytes();
        bytes[0] = hi;
        bytes[1] = lo;
        out.push(
            CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
                form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                view: CompatibilitySuiteIdView { bytes },
            })
            .expect("indexed non-zero suite_id builds validly"),
        );
    }
    out
}

/// Multi-sample seeded `proptest` form builder for [`ReleaseCompatibilitySetProduct`] under `form_descriptor`.
pub fn arb_release_compatibility_set_product_for_form(
    form_descriptor: ReleaseCompatibilitySetFormDescriptor,
) -> ReleaseCompatibilitySetProductStrategy {
    match form_descriptor {
        ReleaseCompatibilitySetFormDescriptor::DualStage => {
            let count_strategy = prop_oneof![
                Just(2_usize),
                Just(MAX_RELEASE_ADMITTED_SUITES),
                3_usize..=8_usize,
            ];
            let classical_evm = arb_classical_statement_for_credential_forms(vec![
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ]);
            let pq_chain = prop_oneof![
                arb_pure_pq_statement_with_chain(Just(SuiteChainFormsIdentifier::ChainPq).boxed()),
                arb_hybrid_statement_with_chain(Just(SuiteChainFormsIdentifier::ChainPq).boxed()),
            ]
            .boxed();
            (
                arb_non_zero_bytes64(),
                count_strategy,
                1_u8..=u8::MAX,
                classical_evm,
                pq_chain,
                arb_compatibility_statement_product(),
            )
                .prop_map(
                    move |(digest, count, seed_byte, classical_stmt, pq_stmt, extra_template)| {
                        let suite_ids = distinct_sorted_suite_ids(count, seed_byte);
                        let mut admitted = Vec::with_capacity(count);
                        for (idx, suite_id) in suite_ids.into_iter().enumerate() {
                            let base_stmt = match idx {
                                0 => &classical_stmt,
                                1 => &pq_stmt,
                                _ => &extra_template,
                            };
                            admitted.push(restamp_statement_suite_id(base_stmt, suite_id));
                        }
                        admitted.sort_by_key(|entry| {
                            let decoded = entry
                                .decode_receipt(CompatibilityStatementReceiptParams {
                                    accepted_form: entry.form_descriptor(),
                                })
                                .expect("admitted entry decodes");
                            suite_id_raw_bytes(decoded.suite_id())
                        });
                        ReleaseCompatibilitySetProduct::try_new(
                            ReleaseCompatibilitySetConstructorParams {
                                form_descriptor,
                                view: ReleaseCompatibilitySetView {
                                    release_form: form_descriptor,
                                    release_set_digest: digest,
                                    admitted_statements: admitted,
                                },
                            },
                        )
                        .expect("seeded DualStage release set encodes validly")
                    },
                )
                .boxed()
        }
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly => {
            let count_strategy = prop_oneof![
                Just(1_usize),
                Just(MAX_RELEASE_ADMITTED_SUITES),
                2_usize..=8_usize,
            ];
            let pq_stmt_strategy = prop_oneof![
                arb_compatibility_statement_product_for_form(
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice
                ),
                arb_compatibility_statement_product_for_form(
                    CompatibilityStatementFormDescriptor::HybridDualCombiner
                ),
            ]
            .boxed();
            (
                arb_non_zero_bytes64(),
                count_strategy,
                1_u8..=u8::MAX,
                pq_stmt_strategy.clone(),
                pq_stmt_strategy,
            )
                .prop_map(move |(digest, count, seed_byte, first_pq, second_pq)| {
                    let suite_ids = distinct_sorted_suite_ids(count, seed_byte);
                    let mut admitted = Vec::with_capacity(count);
                    for (idx, suite_id) in suite_ids.into_iter().enumerate() {
                        let template = if idx % 2 == 0 { &first_pq } else { &second_pq };
                        admitted.push(restamp_statement_suite_id(template, suite_id));
                    }
                    ReleaseCompatibilitySetProduct::try_new(
                        ReleaseCompatibilitySetConstructorParams {
                            form_descriptor,
                            view: ReleaseCompatibilitySetView {
                                release_form: form_descriptor,
                                release_set_digest: digest,
                                admitted_statements: admitted,
                            },
                        },
                    )
                    .expect("seeded PostQuantumOnlyRelease set encodes validly")
                })
                .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` form builder spanning both closed [`ReleaseCompatibilitySetFormDescriptor`] variants.
pub fn arb_release_compatibility_set_product() -> ReleaseCompatibilitySetProductStrategy {
    Union::new(
        ReleaseCompatibilitySetFormDescriptor::ALL
            .into_iter()
            .map(arb_release_compatibility_set_product_for_form),
    )
    .boxed()
}
