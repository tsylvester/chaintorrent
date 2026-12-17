//! Internal delivery-statement and delivery-proof product encoding helpers for `schnorr_prover` `test-support` fixture builders.

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{
    AlternativeDConjunctiveMintProofViewOverrides,
    AlternativeDConjunctiveMintStatementViewOverrides,
    AlternativeDConjunctiveTransferProofViewOverrides,
    AlternativeDConjunctiveTransferStatementViewOverrides,
    ChainedSchnorrMintStatementViewOverrides, ChainedSchnorrTransferStatementViewOverrides,
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementCommonContext,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementView,
    SchnorrBn254G2FirstMessageMintProofViewOverrides,
    SchnorrBn254G2FirstMessageTransferProofViewOverrides, SchnorrG2DirectMintProofViewOverrides,
    SchnorrG2DirectTransferProofViewOverrides, VerifierForm,
    build_alternative_d_conjunctive_mint_proof_view,
    build_alternative_d_conjunctive_mint_statement_view,
    build_alternative_d_conjunctive_transfer_proof_view,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_chained_schnorr_mint_statement_view, build_chained_schnorr_transfer_statement_view,
    build_delivery_proof_product, build_delivery_statement_product,
    build_schnorr_bn254_g2_first_message_mint_proof_view,
    build_schnorr_bn254_g2_first_message_transfer_proof_view,
    build_schnorr_g2_direct_mint_proof_view, build_schnorr_g2_direct_transfer_proof_view,
};
use protocol_products::deployment_identity::{
    EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
};
use protocol_products::merkle_commitment::{MerkleRoot, MerkleRootConstructorParams};

use super::interface::{SchnorrEntitlementBytes, SchnorrPrincipalBytes, SchnorrStatementContext};
use super::interface_material::{SchnorrMintProofMaterial, SchnorrTransferProofMaterial};
use super::mock_product_helpers::{make_param_digest, make_suite_id};

fn encode_principal(principal: SchnorrPrincipalBytes) -> PrincipalId {
    match principal {
        SchnorrPrincipalBytes::Evm20(bytes) => PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
        })
        .expect("non-zero Evm20 principal"),
        SchnorrPrincipalBytes::Protocol64(bytes) => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
            })
            .expect("non-zero Protocol64 principal")
        }
    }
}

fn encode_entitlement(entitlement: SchnorrEntitlementBytes) -> EntitlementId {
    match entitlement {
        SchnorrEntitlementBytes::EvmUint256(bytes) => {
            EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
                view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes }),
            })
            .expect("non-zero EvmUint256 entitlement")
        }
        SchnorrEntitlementBytes::Protocol64(bytes) => {
            EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
                view: EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView { bytes }),
            })
            .expect("non-zero Protocol64 entitlement")
        }
    }
}

fn encode_common_context(ctx: &SchnorrStatementContext) -> DeliveryStatementCommonContext {
    let (old_form, new_form) = match ctx.purpose() {
        DeliveryPurpose::Mint => (
            IntervalIndexFormDescriptor::GenesisZero,
            IntervalIndexFormDescriptor::GenesisZero,
        ),
        DeliveryPurpose::Grant => (
            IntervalIndexFormDescriptor::UnconstrainedU64,
            IntervalIndexFormDescriptor::GenesisZero,
        ),
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => (
            IntervalIndexFormDescriptor::UnconstrainedU64,
            IntervalIndexFormDescriptor::PostGenesisPositive,
        ),
    };
    let old_interval = IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: old_form,
        view: IntervalIndexView {
            interval: ctx.old_interval(),
        },
    })
    .expect("valid old_interval");
    let new_interval = IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: new_form,
        view: IntervalIndexView {
            interval: ctx.new_interval(),
        },
    })
    .expect("valid new_interval");
    let asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: ctx.asset_root_scheme().to_commitment_scheme_id(),
        bytes: ctx.asset_root_bytes(),
    })
    .expect("valid MerkleRoot");
    let pq_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: ctx.pq_anchor_scheme().to_signature_scheme_id(),
            commitment: ctx.recipient_pq_key_commitment_bytes(),
        }),
    })
    .expect("valid ML-DSA-87 PqKeyCommitment");

    DeliveryStatementCommonContext {
        purpose: ctx.purpose(),
        suite_id: make_suite_id(ctx.suite_id_bytes()),
        chain_id: ctx.chain_id(),
        entitlement_contract: encode_principal(ctx.entitlement_contract()),
        asset_root,
        parameter_set_digest: make_param_digest(ctx.parameter_set_digest_bytes()),
        source_entitlement: encode_entitlement(ctx.source_entitlement()),
        target_entitlement: encode_entitlement(ctx.target_entitlement()),
        old_interval,
        new_interval,
        author_principal: encode_principal(ctx.author_principal()),
        recipient_principal: encode_principal(ctx.recipient_principal()),
        recipient_pq_key_commitment: pq_anchor,
        expiry_unix_seconds: ctx.expiry_unix_seconds(),
    }
}

pub(super) fn encode_mint_statement_product_from_context(
    ctx: &SchnorrStatementContext,
    recipient_pk: EnvelopePublicKeyProduct,
    new_envelope: EnvelopeProduct,
) -> DeliveryStatementProduct {
    let common = encode_common_context(ctx);
    let form_descriptor = ctx.expected_statement_form();
    let cs_view = || {
        build_chained_schnorr_mint_statement_view(ChainedSchnorrMintStatementViewOverrides {
            verifier_form: Some(ctx.verifier_form()),
            credential_form: Some(ctx.credential_form()),
            common: Some(common.clone()),
            recipient_envelope_public_key: Some(recipient_pk.clone()),
            new_envelope: Some(new_envelope.clone()),
        })
    };
    let view = match form_descriptor {
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint => {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(cs_view())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => {
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(cs_view())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint => {
            DeliveryStatementView::ChainedSchnorrBn254AssetMint(cs_view())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => {
            DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(cs_view())
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_statement_view(
                    AlternativeDConjunctiveMintStatementViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        common: Some(common),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        recipient_envelope_public_key: Some(recipient_pk),
                        new_envelope: Some(new_envelope),
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(
                build_alternative_d_conjunctive_mint_statement_view(
                    AlternativeDConjunctiveMintStatementViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                        common: Some(common),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        recipient_envelope_public_key: Some(recipient_pk),
                        new_envelope: Some(new_envelope),
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => {
            return build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_transfer_statement_product_from_context(
    ctx: &SchnorrStatementContext,
    author_pk: EnvelopePublicKeyProduct,
    recipient_pk: EnvelopePublicKeyProduct,
    previous_envelope: EnvelopeProduct,
    new_envelope: EnvelopeProduct,
) -> DeliveryStatementProduct {
    let common = encode_common_context(ctx);
    let form_descriptor = ctx.expected_statement_form();
    let prev_digest = ctx
        .previous_envelope_digest()
        .expect("transfer context carries previous_envelope_digest");
    let cs_view = || {
        build_chained_schnorr_transfer_statement_view(
            ChainedSchnorrTransferStatementViewOverrides {
                verifier_form: Some(ctx.verifier_form()),
                credential_form: Some(ctx.credential_form()),
                common: Some(common.clone()),
                author_envelope_public_key: Some(author_pk.clone()),
                recipient_envelope_public_key: Some(recipient_pk.clone()),
                previous_envelope_digest: Some(prev_digest),
                previous_envelope: Some(previous_envelope.clone()),
                new_envelope: Some(new_envelope.clone()),
            },
        )
    };
    let view = match form_descriptor {
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer => {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(cs_view())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => {
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(cs_view())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer => {
            DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(cs_view())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
            DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(cs_view())
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(
                build_alternative_d_conjunctive_transfer_statement_view(
                    AlternativeDConjunctiveTransferStatementViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        common: Some(common),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        author_envelope_public_key: Some(author_pk),
                        recipient_envelope_public_key: Some(recipient_pk),
                        previous_envelope_digest: Some(prev_digest),
                        previous_envelope: Some(previous_envelope),
                        new_envelope: Some(new_envelope),
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(
                build_alternative_d_conjunctive_transfer_statement_view(
                    AlternativeDConjunctiveTransferStatementViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                        common: Some(common),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        author_envelope_public_key: Some(author_pk),
                        recipient_envelope_public_key: Some(recipient_pk),
                        previous_envelope_digest: Some(prev_digest),
                        previous_envelope: Some(previous_envelope),
                        new_envelope: Some(new_envelope),
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => {
            return build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_mint_proof_product_from_material<G1, G2, S>(
    ctx: &SchnorrStatementContext,
    proof: &SchnorrMintProofMaterial<G1, G2, S>,
) -> DeliveryProofProduct {
    let form_descriptor = ctx.expected_proof_form();
    let view = match form_descriptor {
        DeliveryProofFormDescriptor::SchnorrG2DirectMint => DeliveryProofView::SchnorrG2DirectMint(
            build_schnorr_g2_direct_mint_proof_view(SchnorrG2DirectMintProofViewOverrides {
                purpose: Some(proof.purpose),
                schnorr_scalars: Some(proof.scalars_be_bytes),
            }),
        ),
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => {
            DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                build_schnorr_bn254_g2_first_message_mint_proof_view(
                    SchnorrBn254G2FirstMessageMintProofViewOverrides {
                        purpose: Some(proof.purpose),
                        schnorr_scalars: Some(proof.scalars_be_bytes),
                        g2_first_messages: proof.bn254_g2_first_messages,
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_proof_view(
                    AlternativeDConjunctiveMintProofViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        purpose: Some(proof.purpose),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        schnorr_scalars: Some(proof.scalars_be_bytes),
                        ..AlternativeDConjunctiveMintProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeAMint(
                build_alternative_d_conjunctive_mint_proof_view(
                    AlternativeDConjunctiveMintProofViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                        purpose: Some(proof.purpose),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        schnorr_scalars: Some(proof.scalars_be_bytes),
                        ..AlternativeDConjunctiveMintProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => {
            return build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_transfer_proof_product_from_material<G1, G2, S>(
    ctx: &SchnorrStatementContext,
    proof: &SchnorrTransferProofMaterial<G1, G2, S>,
) -> DeliveryProofProduct {
    let form_descriptor = ctx.expected_proof_form();
    let view = match form_descriptor {
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => {
            DeliveryProofView::SchnorrG2DirectTransfer(build_schnorr_g2_direct_transfer_proof_view(
                SchnorrG2DirectTransferProofViewOverrides {
                    purpose: Some(proof.purpose),
                    schnorr_scalars: Some(proof.scalars_be_bytes),
                },
            ))
        }
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => {
            DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(
                build_schnorr_bn254_g2_first_message_transfer_proof_view(
                    SchnorrBn254G2FirstMessageTransferProofViewOverrides {
                        purpose: Some(proof.purpose),
                        schnorr_scalars: Some(proof.scalars_be_bytes),
                        g2_first_messages: proof.bn254_g2_first_messages,
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(
                build_alternative_d_conjunctive_transfer_proof_view(
                    AlternativeDConjunctiveTransferProofViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        purpose: Some(proof.purpose),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        schnorr_scalars: Some(proof.scalars_be_bytes),
                        ..AlternativeDConjunctiveTransferProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(
                build_alternative_d_conjunctive_transfer_proof_view(
                    AlternativeDConjunctiveTransferProofViewOverrides {
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                        purpose: Some(proof.purpose),
                        shared_t3_context_digest: ctx.shared_t3_context_digest(),
                        schnorr_scalars: Some(proof.scalars_be_bytes),
                        ..AlternativeDConjunctiveTransferProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::SchnorrG2DirectMint
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => {
            return build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}
