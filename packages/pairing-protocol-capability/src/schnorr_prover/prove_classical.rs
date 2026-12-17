//! Standalone classical single-use-committing proving (`prove_classical_mint`, `prove_classical_transfer`) and [`ISchnorrProverCapability`] implementation for [`SchnorrProverCapability`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::IPairingCapability;
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParams, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofView, DeliveryPurpose, SchnorrBn254G2FirstMessageMintProofView,
    SchnorrBn254G2FirstMessageTransferProofView, SchnorrG2DirectMintProofView,
    SchnorrG2DirectTransferProofView,
};

use super::interface::SchnorrProverSuiteDeclaration;
use super::interface_capability::{
    AnchorFromBb1MaterialParams, AnchorFromBb1MaterialPayload, BuildChallengeTranscriptReturn,
    BuildMintChallengeTranscriptParams, BuildMintChallengeTranscriptPayload,
    BuildTransferChallengeTranscriptParams, BuildTransferChallengeTranscriptPayload,
    DecodeMintStatementProductParams, DecodeMintStatementProductPayload,
    DecodeMintStatementProductReturn, DecodeMintWitnessProductsParams,
    DecodeMintWitnessProductsPayload, DecodeMintWitnessProductsReturn,
    DecodeTransferStatementProductParams, DecodeTransferStatementProductPayload,
    DecodeTransferStatementProductReturn, DecodeTransferWitnessProductsParams,
    DecodeTransferWitnessProductsPayload, DecodeTransferWitnessProductsReturn,
    DecodeVerificationAnchorParams, DecodeVerificationAnchorPayload,
    DecodeVerificationAnchorReturn, ISchnorrProverCapability, ProveClassicalMintParams,
    ProveClassicalMintPayload, ProveClassicalMintReturn, ProveClassicalTransferParams,
    ProveClassicalTransferPayload, ProveClassicalTransferReturn,
    ProveMintFromBorrowedProductsParams, ProveMintFromBorrowedProductsPayload,
    ProveMintMaterialParams, ProveMintMaterialPayload, ProveMintMaterialReturn,
    ProveTransferFromBorrowedProductsParams, ProveTransferFromBorrowedProductsPayload,
    ProveTransferMaterialParams, ProveTransferMaterialPayload, ProveTransferMaterialReturn,
    ResolveVerificationAnchorParams, ResolveVerificationAnchorPayload,
    ResolveVerificationAnchorReturn, SchnorrSuiteDeclarationParams, SchnorrSuiteDeclarationPayload,
};
use super::interface_error::{
    SchnorrClassicalProveError, SchnorrProverError, SchnorrUnconsumedSingleUseInputs,
};
use super::interface_material::{
    SchnorrClassicalMintOutput, SchnorrClassicalTransferOutput, SchnorrProverCapability,
};

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn prove_classical_mint_impl(
        &self,
        _params: ProveClassicalMintParams,
        payload: ProveClassicalMintPayload<'_>,
    ) -> ProveClassicalMintReturn<P::G1Element, P::G2Element, P::Scalar> {
        let recover =
            |reason: SchnorrProverError,
             witness: Option<protocol_products::credential_forms::ReissueWitnessProduct>,
             coins: protocol_products::envelope_and_pop_forms::WrapCoinsProduct| {
                SchnorrClassicalProveError::new(
                    reason,
                    SchnorrUnconsumedSingleUseInputs {
                        unconsumed_reissue_witness: witness,
                        unconsumed_wrap_coins: coins,
                    },
                )
            };

        let vf = payload.context.verifier_form();
        if vf.is_conjunctive_hybrid() {
            return Err(recover(
                SchnorrProverError::ClassicalProofOperationRejectsConjunctiveForm {
                    verifier_form: vf,
                },
                Some(payload.reissue_witness_product),
                payload.wrap_coins_product,
            ));
        }
        if payload.context.purpose() == DeliveryPurpose::Grant {
            if !payload
                .context
                .identity_scope()
                .admits_holder_assisted_grant()
            {
                return Err(recover(
                    SchnorrProverError::HolderAssistedGrantRefusedForScope {
                        identity_scope: payload.context.identity_scope(),
                    },
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
            if let Err(err) = payload
                .reissue_witness_product
                .admit_holder_assisted_grant()
            {
                return Err(recover(
                    SchnorrProverError::CredentialForms(err),
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
            if let Err(err) = payload.wrap_coins_product.admit_holder_assisted_grant() {
                return Err(recover(
                    SchnorrProverError::EnvelopeForms(err),
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        }

        let proof_material = match self.prove_mint_from_borrowed_products_impl(
            ProveMintFromBorrowedProductsParams,
            ProveMintFromBorrowedProductsPayload {
                context: payload.context,
                parameter_set_product: payload.parameter_set_product,
                statement_product: payload.statement_product,
                reissue_witness_product: &payload.reissue_witness_product,
                wrap_coins_product: &payload.wrap_coins_product,
                nonces: payload.nonces,
            },
        ) {
            Ok(pm) => pm,
            Err(err) => {
                return Err(recover(
                    err,
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        };

        let form_descriptor = payload.context.expected_proof_form();
        let proof_view = match (form_descriptor, proof_material.bn254_g2_first_messages) {
            (DeliveryProofFormDescriptor::SchnorrG2DirectMint, None) => {
                DeliveryProofView::SchnorrG2DirectMint(SchnorrG2DirectMintProofView {
                    purpose: proof_material.purpose,
                    schnorr_scalars: proof_material.scalars_be_bytes,
                })
            }
            (
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint,
                Some(g2_first_messages),
            ) => DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                SchnorrBn254G2FirstMessageMintProofView {
                    purpose: proof_material.purpose,
                    schnorr_scalars: proof_material.scalars_be_bytes,
                    g2_first_messages,
                },
            ),
            (
                DeliveryProofFormDescriptor::SchnorrG2DirectMint
                | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
                | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
                | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
                | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
                | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
                | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
                | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
                None | Some(_),
            ) => {
                return Err(recover(
                    SchnorrProverError::InconsistentMaterialEncoding,
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        };

        let proof_product = match DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
            form_descriptor,
            view: proof_view,
        }) {
            Ok(prod) => prod,
            Err(err) => {
                return Err(recover(
                    SchnorrProverError::DeliveryStatements(err),
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        };

        let mode = match payload.context.purpose() {
            DeliveryPurpose::Grant => SingleUseCommitMode::HolderAssistedGrantEmission,
            DeliveryPurpose::Mint | DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
                SingleUseCommitMode::OutputEmission
            }
        };
        let reissue_witness_commit_receipt = match payload
            .reissue_witness_product
            .commit(SingleUseCommitParams { mode })
        {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                let reason = SchnorrProverError::CredentialForms(commit_err.reason().clone());
                let unconsumed_w = commit_err.into_unconsumed();
                return Err(recover(
                    reason,
                    Some(unconsumed_w),
                    payload.wrap_coins_product,
                ));
            }
        };
        let wrap_coins_commit_receipt = match payload
            .wrap_coins_product
            .commit(SingleUseCommitParams { mode })
        {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                let reason = SchnorrProverError::EnvelopeForms(commit_err.reason().clone());
                let unconsumed_c = commit_err.into_unconsumed();
                return Err(recover(reason, None, unconsumed_c));
            }
        };

        Ok(SchnorrClassicalMintOutput {
            proof_product,
            proof_material,
            reissue_witness_commit_receipt,
            wrap_coins_commit_receipt,
        })
    }

    pub(super) fn prove_classical_transfer_impl(
        &self,
        _params: ProveClassicalTransferParams,
        payload: ProveClassicalTransferPayload<'_>,
    ) -> ProveClassicalTransferReturn<P::G1Element, P::G2Element, P::Scalar> {
        let recover =
            |reason: SchnorrProverError,
             witness: Option<protocol_products::credential_forms::ReissueWitnessProduct>,
             coins: protocol_products::envelope_and_pop_forms::WrapCoinsProduct| {
                SchnorrClassicalProveError::new(
                    reason,
                    SchnorrUnconsumedSingleUseInputs {
                        unconsumed_reissue_witness: witness,
                        unconsumed_wrap_coins: coins,
                    },
                )
            };

        let vf = payload.context.verifier_form();
        if vf.is_conjunctive_hybrid() {
            return Err(recover(
                SchnorrProverError::ClassicalProofOperationRejectsConjunctiveForm {
                    verifier_form: vf,
                },
                Some(payload.reissue_witness_product),
                payload.wrap_coins_product,
            ));
        }
        if payload.context.purpose() == DeliveryPurpose::Grant {
            if !payload
                .context
                .identity_scope()
                .admits_holder_assisted_grant()
            {
                return Err(recover(
                    SchnorrProverError::HolderAssistedGrantRefusedForScope {
                        identity_scope: payload.context.identity_scope(),
                    },
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
            if let Err(err) = payload
                .reissue_witness_product
                .admit_holder_assisted_grant()
            {
                return Err(recover(
                    SchnorrProverError::CredentialForms(err),
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
            if let Err(err) = payload.wrap_coins_product.admit_holder_assisted_grant() {
                return Err(recover(
                    SchnorrProverError::EnvelopeForms(err),
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        }

        let proof_material = match self.prove_transfer_from_borrowed_products_impl(
            ProveTransferFromBorrowedProductsParams,
            ProveTransferFromBorrowedProductsPayload {
                context: payload.context,
                parameter_set_product: payload.parameter_set_product,
                statement_product: payload.statement_product,
                author_secret_key_product: payload.author_secret_key_product,
                reissue_witness_product: &payload.reissue_witness_product,
                wrap_coins_product: &payload.wrap_coins_product,
                nonces: payload.nonces,
            },
        ) {
            Ok(pm) => pm,
            Err(err) => {
                return Err(recover(
                    err,
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        };

        let form_descriptor = payload.context.expected_proof_form();
        let proof_view = match (form_descriptor, proof_material.bn254_g2_first_messages) {
            (DeliveryProofFormDescriptor::SchnorrG2DirectTransfer, None) => {
                DeliveryProofView::SchnorrG2DirectTransfer(SchnorrG2DirectTransferProofView {
                    purpose: proof_material.purpose,
                    schnorr_scalars: proof_material.scalars_be_bytes,
                })
            }
            (
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer,
                Some(g2_first_messages),
            ) => DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(
                SchnorrBn254G2FirstMessageTransferProofView {
                    purpose: proof_material.purpose,
                    schnorr_scalars: proof_material.scalars_be_bytes,
                    g2_first_messages,
                },
            ),
            (
                DeliveryProofFormDescriptor::SchnorrG2DirectMint
                | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
                | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
                | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
                | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
                | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
                | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
                | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
                | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
                None | Some(_),
            ) => {
                return Err(recover(
                    SchnorrProverError::InconsistentMaterialEncoding,
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        };

        let proof_product = match DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
            form_descriptor,
            view: proof_view,
        }) {
            Ok(prod) => prod,
            Err(err) => {
                return Err(recover(
                    SchnorrProverError::DeliveryStatements(err),
                    Some(payload.reissue_witness_product),
                    payload.wrap_coins_product,
                ));
            }
        };

        let mode = match payload.context.purpose() {
            DeliveryPurpose::Grant => SingleUseCommitMode::HolderAssistedGrantEmission,
            DeliveryPurpose::Mint | DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
                SingleUseCommitMode::OutputEmission
            }
        };
        let reissue_witness_commit_receipt = match payload
            .reissue_witness_product
            .commit(SingleUseCommitParams { mode })
        {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                let reason = SchnorrProverError::CredentialForms(commit_err.reason().clone());
                let unconsumed_w = commit_err.into_unconsumed();
                return Err(recover(
                    reason,
                    Some(unconsumed_w),
                    payload.wrap_coins_product,
                ));
            }
        };
        let wrap_coins_commit_receipt = match payload
            .wrap_coins_product
            .commit(SingleUseCommitParams { mode })
        {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                let reason = SchnorrProverError::EnvelopeForms(commit_err.reason().clone());
                let unconsumed_c = commit_err.into_unconsumed();
                return Err(recover(reason, None, unconsumed_c));
            }
        };

        Ok(SchnorrClassicalTransferOutput {
            proof_product,
            proof_material,
            reissue_witness_commit_receipt,
            wrap_coins_commit_receipt,
        })
    }
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> ISchnorrProverCapability
    for SchnorrProverCapability<P, H>
{
    type Scalar = P::Scalar;
    type G1Element = P::G1Element;
    type G2Element = P::G2Element;

    fn suite_declaration(
        &self,
        _params: SchnorrSuiteDeclarationParams,
        _payload: SchnorrSuiteDeclarationPayload,
    ) -> SchnorrProverSuiteDeclaration {
        self.declaration
    }

    fn decode_verification_anchor(
        &self,
        params: DecodeVerificationAnchorParams,
        payload: DecodeVerificationAnchorPayload<'_>,
    ) -> DecodeVerificationAnchorReturn<Self::G1Element, Self::G2Element> {
        self.decode_verification_anchor_impl(params, payload)
    }

    fn anchor_from_bb1_material(
        &self,
        params: AnchorFromBb1MaterialParams,
        payload: AnchorFromBb1MaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> DecodeVerificationAnchorReturn<Self::G1Element, Self::G2Element> {
        self.anchor_from_bb1_material_impl(params, payload)
    }

    fn resolve_verification_anchor(
        &self,
        params: ResolveVerificationAnchorParams,
        payload: ResolveVerificationAnchorPayload<'_>,
    ) -> ResolveVerificationAnchorReturn<Self::G1Element, Self::G2Element> {
        self.resolve_verification_anchor_impl(params, payload)
    }

    fn decode_mint_statement_product(
        &self,
        params: DecodeMintStatementProductParams,
        payload: DecodeMintStatementProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeMintStatementProductReturn<Self::G1Element, Self::G2Element> {
        self.decode_mint_statement_product_impl(params, payload)
    }

    fn decode_transfer_statement_product(
        &self,
        params: DecodeTransferStatementProductParams,
        payload: DecodeTransferStatementProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeTransferStatementProductReturn<Self::G1Element, Self::G2Element> {
        self.decode_transfer_statement_product_impl(params, payload)
    }

    fn build_mint_challenge_transcript(
        &self,
        params: BuildMintChallengeTranscriptParams,
        payload: BuildMintChallengeTranscriptPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> BuildChallengeTranscriptReturn<Self::Scalar> {
        self.build_mint_challenge_transcript_impl(params, payload)
    }

    fn build_transfer_challenge_transcript(
        &self,
        params: BuildTransferChallengeTranscriptParams,
        payload: BuildTransferChallengeTranscriptPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> BuildChallengeTranscriptReturn<Self::Scalar> {
        self.build_transfer_challenge_transcript_impl(params, payload)
    }

    fn decode_mint_witness_products(
        &self,
        params: DecodeMintWitnessProductsParams,
        payload: DecodeMintWitnessProductsPayload<'_>,
    ) -> DecodeMintWitnessProductsReturn<Self::Scalar> {
        self.decode_mint_witness_products_impl(params, payload)
    }

    fn decode_transfer_witness_products(
        &self,
        params: DecodeTransferWitnessProductsParams,
        payload: DecodeTransferWitnessProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeTransferWitnessProductsReturn<Self::Scalar> {
        self.decode_transfer_witness_products_impl(params, payload)
    }

    fn prove_mint_material(
        &self,
        params: ProveMintMaterialParams,
        payload: ProveMintMaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> ProveMintMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.prove_mint_material_impl(params, payload)
    }

    fn prove_transfer_material(
        &self,
        params: ProveTransferMaterialParams,
        payload: ProveTransferMaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> ProveTransferMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.prove_transfer_material_impl(params, payload)
    }

    fn prove_mint_from_borrowed_products(
        &self,
        params: ProveMintFromBorrowedProductsParams,
        payload: ProveMintFromBorrowedProductsPayload<'_>,
    ) -> ProveMintMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.prove_mint_from_borrowed_products_impl(params, payload)
    }

    fn prove_transfer_from_borrowed_products(
        &self,
        params: ProveTransferFromBorrowedProductsParams,
        payload: ProveTransferFromBorrowedProductsPayload<'_>,
    ) -> ProveTransferMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.prove_transfer_from_borrowed_products_impl(params, payload)
    }

    fn prove_classical_mint(
        &self,
        params: ProveClassicalMintParams,
        payload: ProveClassicalMintPayload<'_>,
    ) -> ProveClassicalMintReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.prove_classical_mint_impl(params, payload)
    }

    fn prove_classical_transfer(
        &self,
        params: ProveClassicalTransferParams,
        payload: ProveClassicalTransferPayload<'_>,
    ) -> ProveClassicalTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.prove_classical_transfer_impl(params, payload)
    }
}
