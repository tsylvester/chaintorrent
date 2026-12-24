//! Multi-sample seeded `proptest` producer-contract sample generators across all five `chain-forms-port` operations for `Evm` and `Pq`.

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, prop_oneof};
use proptest::sample;
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, CompatibilityStatementView,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, DeploymentHashCardReceiptParams,
    PairingCollaboratorBindingView, ReleaseCompatibilitySetConstructorParams,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
    ReleaseCompatibilitySetReceiptParams, ReleaseCompatibilitySetView,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier, arb_compatibility_statement_product_for_form,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{CompatibilitySuiteId, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, arb_did_document_anchor_for_form,
    arb_handshake_key_commitment_for_form, arb_pq_key_commitment_for_form,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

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

pub(super) struct StatementCompatAlignment {
    pub(super) identifier: ChainFormsIdentifier,
    pub(super) suite_id: CompatibilitySuiteId,
    pub(super) credential_form: CredentialForm,
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) verifier_form: VerifierForm,
    pub(super) commitment_scheme: Option<CommitmentSchemeId>,
}

fn kem_construction_for(credential_form: CredentialForm) -> SuiteKemConstructionIdentifier {
    match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            SuiteKemConstructionIdentifier::C12Mp
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => SuiteKemConstructionIdentifier::Bb1DepthOne,
        CredentialForm::AlternativeDDualEntitlement => {
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1
        }
    }
}

fn envelope_construction_for(
    envelope_algebra: EnvelopeAlgebraIdentifier,
) -> SuiteEnvelopeConstructionIdentifier {
    match envelope_algebra {
        EnvelopeAlgebraIdentifier::ModuleLweCat5 | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
            SuiteEnvelopeConstructionIdentifier::MlweEnvelope
        }
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 | EnvelopeAlgebraIdentifier::ElGamalBn254 => {
            SuiteEnvelopeConstructionIdentifier::PairingElGamal
        }
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal
        }
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            SuiteEnvelopeConstructionIdentifier::MlweEnvelope
        }
    }
}

fn proof_construction_for(verifier_form: VerifierForm) -> SuiteProofConstructionIdentifier {
    match verifier_form {
        VerifierForm::Lnp22VeCat5RegimeB
        | VerifierForm::Lnp22VeCat5RegimeA
        | VerifierForm::Lnp22VeCat3RegimeB
        | VerifierForm::Lnp22VeCat3RegimeA => SuiteProofConstructionIdentifier::Lnp22Ve,
        VerifierForm::SchnorrG2Direct | VerifierForm::SchnorrBn254G2FirstMessage => {
            SuiteProofConstructionIdentifier::SchnorrFs
        }
        VerifierForm::AlternativeDConjunctiveRegimeB
        | VerifierForm::AlternativeDConjunctiveRegimeA => {
            SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr
        }
    }
}

fn pairing_collaborators_for(
    capability_choice: AlgebraicCapabilityChoice,
) -> PairingCollaboratorBindingView {
    match capability_choice {
        AlgebraicCapabilityChoice::Bn254 => PairingCollaboratorBindingView {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
        },
        AlgebraicCapabilityChoice::Bls12_381 => PairingCollaboratorBindingView {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
        AlgebraicCapabilityChoice::DualModuleLweBls12_381
        | AlgebraicCapabilityChoice::ModuleLweCat5
        | AlgebraicCapabilityChoice::ModuleLweCat3 => PairingCollaboratorBindingView {
            hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
    }
}

fn apply_compat_alignment(
    common: &mut CompatibilityStatementCommonContext,
    target: StatementCompatAlignment,
) {
    let capability_choice = target.credential_form.capability_choice();
    common.suite_id = target.suite_id;
    common.chain_forms = target.identifier.to_suite_chain_forms();
    common.capability_choice = capability_choice;
    common.credential_form = target.credential_form;
    common.identity_scope = target.credential_form.identity_scope();
    common.kem_construction = kem_construction_for(target.credential_form);
    common.envelope_algebra = target.envelope_algebra;
    common.envelope_construction = envelope_construction_for(target.envelope_algebra);
    common.verifier_form = target.verifier_form;
    common.statement_version = target.verifier_form.statement_version();
    common.proof_construction = proof_construction_for(target.verifier_form);
    if !common.kdf.admits_capability_choice(capability_choice) {
        common.kdf = SuiteKdfIdentifier::Kmac256;
    }
    if let Some(scheme) = target.commitment_scheme {
        common.commitment_scheme = scheme;
    } else if capability_choice.uses_lattice_algebra() {
        common.commitment_scheme = CommitmentSchemeId::CtMerkle512_4kV1;
    }
}

pub(super) fn align_compat_for_statement(
    base: &CompatibilityStatementProduct,
    target: StatementCompatAlignment,
) -> CompatibilityStatementProduct {
    let form = base.form_descriptor();
    let mut view = base
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: form,
        })
        .expect("arb_compatibility_statement_product_for_form decodes cleanly");
    let capability_choice = target.credential_form.capability_choice();
    match &mut view {
        CompatibilityStatementView::PurePostQuantumLattice(pq) => {
            apply_compat_alignment(&mut pq.common, target);
        }
        CompatibilityStatementView::HybridDualCombiner(hyb) => {
            apply_compat_alignment(&mut hyb.common, target);
            hyb.pairing_collaborators = pairing_collaborators_for(capability_choice);
        }
        CompatibilityStatementView::ClassicalPairingLaunch(cls) => {
            apply_compat_alignment(&mut cls.common, target);
            cls.pairing_collaborators = pairing_collaborators_for(capability_choice);
        }
    }
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("statement-aligned compatibility statement re-encodes cleanly")
}

pub(super) fn align_release_set_for_register_deployment(
    identifier: ChainFormsIdentifier,
    reg_hc_form: DeploymentHashCardFormDescriptor,
    raw_rel_set: ReleaseCompatibilitySetProduct,
    hc_prod: &DeploymentHashCardProduct,
) -> (
    ReleaseCompatibilitySetProduct,
    ReleaseCompatibilitySetFormDescriptor,
) {
    if identifier == ChainFormsIdentifier::Pq
        && raw_rel_set.form_descriptor() != ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
    {
        let rel_view = raw_rel_set
            .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                accepted_form: raw_rel_set.form_descriptor(),
            })
            .expect("seeded ReleaseCompatibilitySetProduct decodes");
        let hc_view = hc_prod
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: reg_hc_form,
                admitted_release_set: None,
            })
            .expect("seeded DeploymentHashCardProduct decodes");
        let pq_rel_set =
            ReleaseCompatibilitySetProduct::try_new(ReleaseCompatibilitySetConstructorParams {
                form_descriptor: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                view: ReleaseCompatibilitySetView {
                    release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    release_set_digest: rel_view.release_set_digest,
                    admitted_statements: vec![hc_view.compatibility_statement],
                },
            })
            .expect("PostQuantumOnly release set admitting ChainPq lattice hash card encodes");
        (
            pq_rel_set,
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        )
    } else {
        let form = raw_rel_set.form_descriptor();
        (raw_rel_set, form)
    }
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
