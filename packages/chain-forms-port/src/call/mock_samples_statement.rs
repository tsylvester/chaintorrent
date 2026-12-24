//! Seeded `proptest` delivery-settlement and recipient-PoP statement-transcript producer sample generators for [`super::mock_producer`].

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, prop_oneof};
use proptest::sample;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    arb_compatibility_statement_product_for_form,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryStatementConstructorParams, DeliveryStatementFormDescriptor, DeliveryStatementProduct,
    DeliveryStatementReceiptParams, DeliveryStatementView, VerifierForm,
    arb_delivery_statement_product_for_form,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, ParameterSetDigestFormDescriptor,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView, SettlementTierIdentifier,
    arb_entitlement_id_for_form, arb_principal_id_for_form, build_compatibility_suite_id,
};
use protocol_products::envelope_and_pop_forms::{
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParams,
    PopStatementProductReceiptParams, PopStatementView, arb_pop_statement_product_for_form,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, arb_chain_pq_caip2_chain_id,
    arb_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, arb_pq_key_commitment_for_form,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind, MerkleRoot, MerkleRootForm,
    MerkleRootView, arb_merkle_root_product,
};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclaration, ChainFormsIdentifier,
    ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptFormDescriptor, ContentTermsFormExpectation,
    DeliveryStatementInputForms, HashCardFormExpectation, PaymentAssetFormExpectation,
    RecipientPopInputForms,
};
use crate::port::{
    DeliveryStatementTranscriptInput, EncodeStatementTranscriptInput,
    EncodeStatementTranscriptParams, RecipientPopTranscriptInput,
};

use super::interface_contract::InternalSeedStrategy;
use super::mock_samples::{
    StatementCompatAlignment, align_compat_for_statement, plan_for_identifier_and_release,
};

#[derive(Clone, Debug)]
pub(super) struct StatementTranscriptSeed {
    pub(super) params: EncodeStatementTranscriptParams,
    pub(super) input: EncodeStatementTranscriptInput,
}

fn fallback_principal(form: PrincipalIdFormDescriptor, fill: u8) -> PrincipalId {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
            .expect("fallback 20B principal encodes")
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                }),
            })
            .expect("fallback 64B principal encodes")
        }
    }
}

fn fallback_entitlement(form: EntitlementIdFormDescriptor, fill: u8) -> EntitlementId {
    match form {
        EntitlementIdFormDescriptor::EvmUint256 => {
            EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor: form,
                view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                    bytes: [fill; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                }),
            })
            .expect("fallback uint256 entitlement encodes")
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => {
            EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor: form,
                view: EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                    bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                }),
            })
            .expect("fallback bytes64 entitlement encodes")
        }
    }
}

struct DeliveryAlignmentTargets {
    contract_p: PrincipalId,
    author_p: PrincipalId,
    recipient_p: PrincipalId,
    src_e: EntitlementId,
    dst_e: EntitlementId,
    ct_root: MerkleRoot,
}

fn pop_credential_and_verifier(
    pop_form: PopStatementFormDescriptor,
) -> (CredentialForm, VerifierForm) {
    match pop_form {
        PopStatementFormDescriptor::SchnorrBls12_381Pop => (
            CredentialForm::BonehBoyenBls12_381Asset,
            VerifierForm::SchnorrG2Direct,
        ),
        PopStatementFormDescriptor::SchnorrBn254Pop => (
            CredentialForm::BonehBoyenBn254Asset,
            VerifierForm::SchnorrBn254G2FirstMessage,
        ),
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
        | PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
        | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => (
            CredentialForm::C12MpCat5Asset,
            VerifierForm::Lnp22VeCat5RegimeB,
        ),
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => (
            CredentialForm::C12MpCat3Asset,
            VerifierForm::Lnp22VeCat3RegimeB,
        ),
        PopStatementFormDescriptor::AlternativeDDualPop => (
            CredentialForm::AlternativeDDualEntitlement,
            VerifierForm::AlternativeDConjunctiveRegimeB,
        ),
    }
}

fn align_delivery_common(
    common: &mut protocol_products::delivery_statements::DeliveryStatementCommonContext,
    identifier: ChainFormsIdentifier,
    stmt_form: DeliveryStatementFormDescriptor,
    targets: DeliveryAlignmentTargets,
) {
    let DeliveryAlignmentTargets {
        contract_p,
        author_p,
        recipient_p,
        src_e,
        dst_e,
        ct_root,
    } = targets;
    let p_form = identifier.principal_form();
    let e_form = identifier.entitlement_form();
    common.entitlement_contract = contract_p;
    common.author_principal = author_p.clone();
    common.recipient_principal = if common.purpose.requires_distinct_principals() {
        if recipient_p != author_p {
            recipient_p
        } else {
            let alt = fallback_principal(p_form, 0xEE);
            if alt != author_p {
                alt
            } else {
                fallback_principal(p_form, 0xDD)
            }
        }
    } else {
        recipient_p
    };
    common.source_entitlement = src_e.clone();
    common.target_entitlement = if common.purpose.requires_distinct_entitlements() {
        if dst_e != src_e {
            dst_e
        } else {
            let alt = fallback_entitlement(e_form, 0xEE);
            if alt != src_e {
                alt
            } else {
                fallback_entitlement(e_form, 0xDD)
            }
        }
    } else {
        src_e
    };
    if (identifier == ChainFormsIdentifier::Pq
        || stmt_form.capability_choice().uses_lattice_algebra())
        && common.asset_root.scheme_id() == CommitmentSchemeId::Blake3Bao1k
    {
        common.asset_root = ct_root;
    }
}

pub(super) fn arb_statement_transcript_seed(
    declaration: ChainFormsDeclaration,
) -> InternalSeedStrategy<StatementTranscriptSeed> {
    let identifier = declaration.identifier;
    let p_form = identifier.principal_form();
    let e_form = identifier.entitlement_form();
    let release_form = match identifier {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let ct_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };

    let del_forms = declaration.accepted_delivery_statement_forms.to_vec();
    let delivery_strategy = sample::select(del_forms)
        .prop_flat_map(move |stmt_form| {
            let compat_form = CompatibilityStatementFormDescriptor::from_capability_choice(
                stmt_form.capability_choice(),
            );
            (
                Just(stmt_form),
                Just(compat_form),
                arb_delivery_statement_product_for_form(stmt_form),
                arb_compatibility_statement_product_for_form(compat_form),
                arb_principal_id_for_form(p_form),
                arb_principal_id_for_form(p_form),
                arb_principal_id_for_form(p_form),
                arb_entitlement_id_for_form(e_form),
                arb_entitlement_id_for_form(e_form),
                arb_merkle_root_product(ct_root_form),
            )
        })
        .prop_map(
            move |(
                stmt_form,
                compat_form,
                raw_stmt,
                raw_compat,
                p_contract,
                p_author,
                p_recipient,
                e_src,
                e_dst,
                ct_root_prod,
            )| {
                let decoded_root = ct_root_prod
                    .decode_receipt(DecodeMerkleRootParams {
                        accepted_form: ct_root_form,
                    })
                    .expect("seeded MerkleRootProduct decodes");
                let ct_root = match decoded_root.view {
                    MerkleRootView::PlaintextPublic { root }
                    | MerkleRootView::PlaintextKeyed { root, .. }
                    | MerkleRootView::Ciphertext { root, .. }
                    | MerkleRootView::Sidecar { root, .. }
                    | MerkleRootView::ClaimSet { root, .. } => Some(root),
                    MerkleRootView::PlaintextAbsent => None,
                }
                .expect("PlaintextPublic carries Some(MerkleRoot)");
                let mut stmt_view = raw_stmt
                    .decode_receipt(DeliveryStatementReceiptParams {
                        accepted_form: stmt_form,
                    })
                    .expect("seeded DeliveryStatementProduct decodes");
                let (suite_id, chain_id, purpose, old_iv, new_iv, asset_scheme) = {
                    let common = match &mut stmt_view {
                        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
                        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
                        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
                        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => {
                            &mut v.common
                        }
                        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
                        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
                        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
                        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => {
                            &mut v.common
                        }
                        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(v)
                        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(v)
                        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(v)
                        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(v) => &mut v.common,
                        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
                        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => {
                            &mut v.common
                        }
                        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
                        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => {
                            &mut v.common
                        }
                    };
                    align_delivery_common(
                        common,
                        identifier,
                        stmt_form,
                        DeliveryAlignmentTargets {
                            contract_p: p_contract,
                            author_p: p_author,
                            recipient_p: p_recipient,
                            src_e: e_src,
                            dst_e: e_dst,
                            ct_root,
                        },
                    );
                    (
                        common.suite_id.clone(),
                        common.chain_id,
                        common.purpose,
                        common.old_interval.form_descriptor(),
                        common.new_interval.form_descriptor(),
                        common.asset_root.scheme_id(),
                    )
                };
                let delivery_statement =
                    DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
                        form_descriptor: stmt_form,
                        view: stmt_view,
                    })
                    .expect("aligned DeliveryStatementProduct re-encodes");
                let compatibility_statement = align_compat_for_statement(
                    &raw_compat,
                    StatementCompatAlignment {
                        identifier,
                        suite_id,
                        credential_form: stmt_form.credential_form(),
                        envelope_algebra: stmt_form.envelope_algebra(),
                        verifier_form: stmt_form.verifier_form(),
                        commitment_scheme: Some(asset_scheme),
                    },
                );
                let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: identifier.caip2_namespace(),
                    chain_id,
                })
                .expect("nonzero statement chain_id builds Caip2ChainId");
                let expected_transcript_form = ChainStatementTranscriptFormDescriptor::Delivery(
                    ChainDeliveryTranscriptFormDescriptor::resolve(identifier, stmt_form)
                        .expect("accepted delivery statement form resolves for member"),
                );
                let asset_root_form = MerkleRootForm::PlaintextKeyed {
                    scheme_id: asset_scheme,
                    codec_kind: MerkleCodecKind::EvmAbi,
                };
                let plan_params = plan_for_identifier_and_release(
                    identifier,
                    release_form,
                    HashCardFormExpectation::Unconstrained,
                    ContentTermsFormExpectation::Unconstrained,
                    PaymentAssetFormExpectation::Unconstrained,
                );
                StatementTranscriptSeed {
                    params: EncodeStatementTranscriptParams {
                        plan_params,
                        input_forms: ChainStatementInputForms::DeliveryStatement(
                            DeliveryStatementInputForms {
                                statement_form: stmt_form,
                                verifier_form: stmt_form.verifier_form(),
                                credential_form: stmt_form.credential_form(),
                                envelope_algebra: stmt_form.envelope_algebra(),
                                purpose,
                                compatibility_statement_form: compat_form,
                                word_layout: identifier.word_layout(),
                                entitlement_contract_form: p_form,
                                author_principal_form: p_form,
                                recipient_principal_form: p_form,
                                source_entitlement_form: e_form,
                                target_entitlement_form: e_form,
                                old_interval_form: old_iv,
                                new_interval_form: new_iv,
                                asset_root_form,
                                parameter_set_digest_form:
                                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                                recipient_pq_anchor_form:
                                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                                settlement_tier: SettlementTierIdentifier::Soft,
                                hash_card_form: HashCardFormExpectation::Unconstrained,
                                content_terms_form: ContentTermsFormExpectation::Unconstrained,
                                payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
                            },
                        ),
                        expected_compatibility_form: compat_form,
                        expected_transcript_form,
                    },
                    input: EncodeStatementTranscriptInput::DeliverySettlement(
                        DeliveryStatementTranscriptInput {
                            caip2_chain_id,
                            compatibility_statement,
                            delivery_statement,
                        },
                    ),
                }
            },
        )
        .boxed();

    let pop_forms = declaration.accepted_pop_statement_forms.to_vec();
    let caip2_strategy = match identifier {
        ChainFormsIdentifier::Evm => arb_eip155_caip2_chain_id()
            .prop_map(|c| c.into_caip2_chain_id())
            .boxed(),
        ChainFormsIdentifier::Pq => arb_chain_pq_caip2_chain_id()
            .prop_map(|c| c.into_caip2_chain_id())
            .boxed(),
    };
    let pop_strategy = sample::select(pop_forms)
        .prop_flat_map(move |pop_form| {
            let cap = pop_form
                .envelope_algebra()
                .capability_choice()
                .expect("on-chain PoP form carries capability_choice");
            let compat_form = CompatibilityStatementFormDescriptor::from_capability_choice(cap);
            (
                Just(pop_form),
                Just(compat_form),
                arb_pop_statement_product_for_form(pop_form),
                arb_compatibility_statement_product_for_form(compat_form),
                arb_principal_id_for_form(p_form),
                arb_principal_id_for_form(p_form),
                arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                caip2_strategy.clone(),
            )
        })
        .prop_map(
            move |(
                pop_form,
                compat_form,
                raw_pop,
                raw_compat,
                principal,
                registry_contract,
                registrant_pq_key_commitment,
                caip2_chain_id,
            )| {
                let mut pop_view = raw_pop
                    .decode_receipt(PopStatementProductReceiptParams {
                        accepted_form: pop_form,
                    })
                    .expect("seeded PopStatementProduct decodes");
                let suite_id = match &mut pop_view {
                    PopStatementView::MlweCat5T1ShortKeyPop(v)
                    | PopStatementView::MlweCat3T1ShortKeyPop(v) => {
                        v.recipient_principal = principal;
                        v.suite_id.clone()
                    }
                    PopStatementView::SchnorrBls12_381Pop(v) => {
                        v.recipient_principal = principal;
                        v.suite_id.clone()
                    }
                    PopStatementView::SchnorrBn254Pop(v) => {
                        v.recipient_principal = principal;
                        v.suite_id.clone()
                    }
                    PopStatementView::AlternativeDDualPop(v) => {
                        v.recipient_principal = principal;
                        v.suite_id.clone()
                    }
                    PopStatementView::MlKem1024PairwiseDeviceBinding(_)
                    | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_) => {
                        build_compatibility_suite_id(
                            CompatibilitySuiteIdConstructorParamsOverrides::default(),
                        )
                    }
                };
                let pop_statement =
                    PopStatementProduct::try_new(PopStatementProductConstructorParams {
                        form_descriptor: pop_form,
                        view: pop_view,
                    })
                    .expect("aligned PopStatementProduct re-encodes");
                let (credential_form, verifier_form) = pop_credential_and_verifier(pop_form);
                let compatibility_statement = align_compat_for_statement(
                    &raw_compat,
                    StatementCompatAlignment {
                        identifier,
                        suite_id,
                        credential_form,
                        envelope_algebra: pop_form.envelope_algebra(),
                        verifier_form,
                        commitment_scheme: None,
                    },
                );
                let expected_transcript_form = ChainStatementTranscriptFormDescriptor::RecipientPop(
                    ChainPopTranscriptFormDescriptor::resolve(identifier, pop_form)
                        .expect("accepted PoP form resolves for member"),
                );
                let plan_params = plan_for_identifier_and_release(
                    identifier,
                    release_form,
                    HashCardFormExpectation::Unconstrained,
                    ContentTermsFormExpectation::Unconstrained,
                    PaymentAssetFormExpectation::Unconstrained,
                );
                StatementTranscriptSeed {
                    params: EncodeStatementTranscriptParams {
                        plan_params,
                        input_forms: ChainStatementInputForms::RecipientPopRegistration(
                            RecipientPopInputForms {
                                pop_form,
                                compatibility_statement_form: compat_form,
                                word_layout: identifier.word_layout(),
                                principal_form: p_form,
                                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            },
                        ),
                        expected_compatibility_form: compat_form,
                        expected_transcript_form,
                    },
                    input: EncodeStatementTranscriptInput::RecipientPopRegistration(
                        RecipientPopTranscriptInput {
                            caip2_chain_id,
                            compatibility_statement,
                            registry_contract,
                            registrant_pq_key_commitment,
                            pop_statement,
                        },
                    ),
                }
            },
        )
        .boxed();

    prop_oneof![delivery_strategy, pop_strategy].boxed()
}
