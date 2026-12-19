//! Multi-sample seeded `proptest` producer-contract sample generators across all five `chain-forms-port` operations for `Evm` and `Pq`.

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, prop_oneof};
use proptest::sample;
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParams, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams, CompatibilityStatementView,
    ReleaseCompatibilitySetFormDescriptor, arb_compatibility_statement_product_for_form,
};
use protocol_products::deployment_identity::{CompatibilitySuiteId, SettlementTierIdentifier};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, arb_did_document_anchor_for_form,
    arb_handshake_key_commitment_for_form, arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    ChainFormsDeclaration, ChainFormsIdentifier, ChainFormsPlanConstructorParams,
    ChainFormsPlanParams, ChainIdentityInputForms, ContentTermsFormExpectation,
    EvmIdentityInputForms, HashCardFormExpectation, PaymentAssetFormExpectation,
    PqIdentityInputForms,
};
use crate::port::{
    DerivePrincipalInput, DerivePrincipalParams, EvmPrincipalBindingInput, PqPrincipalBindingInput,
};

use super::interface_contract::InternalSeedStrategy;

#[derive(Clone, Debug)]
pub(super) struct PrincipalDerivationSeed {
    pub(super) params: DerivePrincipalParams,
    pub(super) input: DerivePrincipalInput,
}

pub(super) fn plan_for_identifier_and_release(
    identifier: ChainFormsIdentifier,
    release_form: ReleaseCompatibilitySetFormDescriptor,
    hash_card_form: HashCardFormExpectation,
    content_terms_form: ContentTermsFormExpectation,
    payment_asset_form: PaymentAssetFormExpectation,
) -> ChainFormsPlanParams {
    ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier,
        release_compatibility_form: release_form,
        expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
        expected_hash_card_form: hash_card_form,
        expected_content_terms_form: content_terms_form,
        expected_payment_asset_form: payment_asset_form,
    })
}

pub(super) fn align_compatibility_statement(
    base: &CompatibilityStatementProduct,
    identifier: ChainFormsIdentifier,
    suite_override: Option<CompatibilitySuiteId>,
) -> CompatibilityStatementProduct {
    let form = base.form_descriptor();
    let mut view = base
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: form,
        })
        .expect("arb_compatibility_statement_product_for_form decodes cleanly");
    let suite_chain = identifier.to_suite_chain_forms();
    match &mut view {
        CompatibilityStatementView::PurePostQuantumLattice(pq) => {
            pq.common.chain_forms = suite_chain;
            if let Some(suite_id) = suite_override {
                pq.common.suite_id = suite_id;
            }
        }
        CompatibilityStatementView::HybridDualCombiner(hyb) => {
            hyb.common.chain_forms = suite_chain;
            if let Some(suite_id) = suite_override {
                hyb.common.suite_id = suite_id;
            }
        }
        CompatibilityStatementView::ClassicalPairingLaunch(cls) => {
            cls.common.chain_forms = suite_chain;
            if let Some(suite_id) = suite_override {
                cls.common.suite_id = suite_id;
            }
        }
    }
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("aligned compatibility statement re-encodes cleanly")
}

pub(super) fn arb_principal_derivation_seed(
    declaration: ChainFormsDeclaration,
) -> InternalSeedStrategy<PrincipalDerivationSeed> {
    let identifier = declaration.identifier;
    match identifier {
        ChainFormsIdentifier::Evm => {
            let release_and_hk = prop_oneof![
                Just((
                    ReleaseCompatibilitySetFormDescriptor::DualStage,
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                )),
                Just((
                    ReleaseCompatibilitySetFormDescriptor::DualStage,
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                )),
                Just((
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                )),
            ];
            release_and_hk
                .prop_flat_map(move |(release_form, hk_form)| {
                    let compat_forms: Vec<CompatibilityStatementFormDescriptor> = declaration
                        .accepted_compatibility_statement_forms
                        .iter()
                        .copied()
                        .filter(|f| release_form.admits_statement_form(*f))
                        .collect();
                    (
                        Just(release_form),
                        Just(hk_form),
                        sample::select(compat_forms).prop_flat_map(|cf| {
                            (Just(cf), arb_compatibility_statement_product_for_form(cf))
                        }),
                        arb_handshake_key_commitment_for_form(hk_form),
                        arb_pq_key_commitment_for_form(
                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        ),
                        arb_did_document_anchor_for_form(
                            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                        ),
                    )
                })
                .prop_map(
                    move |(
                        release_form,
                        hk_form,
                        (compat_form, raw_compat),
                        handshake_key_commitment,
                        pq_key_commitment,
                        did_document_anchor,
                    )| {
                        let compatibility_statement =
                            align_compatibility_statement(&raw_compat, identifier, None);
                        let plan_params = plan_for_identifier_and_release(
                            identifier,
                            release_form,
                            HashCardFormExpectation::Unconstrained,
                            ContentTermsFormExpectation::Unconstrained,
                            PaymentAssetFormExpectation::Unconstrained,
                        );
                        PrincipalDerivationSeed {
                            params: DerivePrincipalParams {
                                plan_params,
                                input_forms: ChainIdentityInputForms::EvmBytes20(
                                    EvmIdentityInputForms {
                                        word_layout: identifier.word_layout(),
                                        handshake_commitment_form: hk_form,
                                        pq_anchor_form:
                                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                                        did_anchor_form:
                                            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                                    },
                                ),
                                expected_identity_form: identifier.identity_form(),
                                expected_compatibility_form: compat_form,
                            },
                            input: DerivePrincipalInput::EvmAccount(EvmPrincipalBindingInput {
                                compatibility_statement,
                                handshake_key_commitment,
                                pq_key_commitment,
                                did_document_anchor,
                            }),
                        }
                    },
                )
                .boxed()
        }
        ChainFormsIdentifier::Pq => {
            let compat_forms = declaration.accepted_compatibility_statement_forms.to_vec();
            (
                sample::select(compat_forms).prop_flat_map(|cf| {
                    (Just(cf), arb_compatibility_statement_product_for_form(cf))
                }),
                arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                arb_did_document_anchor_for_form(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
            )
                .prop_map(
                    move |((compat_form, raw_compat), pq_key_commitment, did_document_anchor)| {
                        let compatibility_statement =
                            align_compatibility_statement(&raw_compat, identifier, None);
                        let plan_params = plan_for_identifier_and_release(
                            identifier,
                            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                            HashCardFormExpectation::Unconstrained,
                            ContentTermsFormExpectation::Unconstrained,
                            PaymentAssetFormExpectation::Unconstrained,
                        );
                        PrincipalDerivationSeed {
                            params: DerivePrincipalParams {
                                plan_params,
                                input_forms: ChainIdentityInputForms::PqBytes64Native(
                                    PqIdentityInputForms {
                                        word_layout: identifier.word_layout(),
                                        pq_anchor_form:
                                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                                        did_anchor_form:
                                            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                                    },
                                ),
                                expected_identity_form: identifier.identity_form(),
                                expected_compatibility_form: compat_form,
                            },
                            input: DerivePrincipalInput::PqNativePrincipal(
                                PqPrincipalBindingInput {
                                    compatibility_statement,
                                    pq_key_commitment,
                                    did_document_anchor,
                                },
                            ),
                        }
                    },
                )
                .boxed()
        }
    }
}
