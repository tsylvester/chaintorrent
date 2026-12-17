//! Boundary-product and `CD-03` contract-state verification (`verify_mint_products`, `verify_transfer_products`, `verify_delivery_products`) and [`ISchnorrVerifierCapability`] implementation for [`SchnorrVerifierCapability`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::IPairingCapability;
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementReceiptParams,
    DeliveryStatementView,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductReceiptParams, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductReceiptParams,
};

use crate::schnorr_prover::{
    DecodeMintStatementProductParams, DecodeMintStatementProductPayload,
    DecodeTransferStatementProductParams, DecodeTransferStatementProductPayload,
    ISchnorrProverCapability, SchnorrStatementContext,
};

use super::interface::{
    ExtractedMintEmbeddedProducts, ExtractedTransferEmbeddedProducts,
    InternalExtractedMintProductsReturn, InternalExtractedTransferProductsReturn,
    InternalUnitReturn, SchnorrContractStateSlot, SchnorrExpectedContractState,
    SchnorrVerifierSuiteDeclaration,
};
use super::interface_capability::{
    DecodeSchnorrProofProductParams, DecodeSchnorrProofProductPayload,
    DecodeSchnorrProofProductReturn, ISchnorrVerifierCapability, VerifierDecodeAnchorParams,
    VerifierDecodeAnchorPayload, VerifierDecodeAnchorReturn, VerifierSuiteDeclarationParams,
    VerifierSuiteDeclarationPayload, VerifyDeliveryProductsParams, VerifyDeliveryProductsPayload,
    VerifyDeliveryReturn, VerifyMintMaterialParams, VerifyMintMaterialPayload,
    VerifyMintProductsParams, VerifyMintProductsPayload, VerifyMintReturn,
    VerifyTransferMaterialParams, VerifyTransferMaterialPayload, VerifyTransferProductsParams,
    VerifyTransferProductsPayload, VerifyTransferReturn,
};
use super::interface_error::SchnorrVerifierError;
use super::interface_material::{
    SchnorrDecodedProof, SchnorrDeliveryVerificationReceipt, SchnorrVerifierCapability,
};

fn extract_mint_embedded_products(
    statement_form: DeliveryStatementFormDescriptor,
    view: &DeliveryStatementView,
) -> InternalExtractedMintProductsReturn<'_> {
    match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => {
            Ok(ExtractedMintEmbeddedProducts {
                recipient_public_key: &v.recipient_envelope_public_key,
                new_envelope: &v.new_envelope,
            })
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => {
            Ok(ExtractedMintEmbeddedProducts {
                recipient_public_key: &v.recipient_envelope_public_key,
                new_envelope: &v.new_envelope,
            })
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(_) => {
            Err(SchnorrVerifierError::StatementFormDisagreesWithRelation {
                expected_chained_transfer: false,
                statement_form,
            })
        }
    }
}

fn extract_transfer_embedded_products(
    statement_form: DeliveryStatementFormDescriptor,
    view: &DeliveryStatementView,
) -> InternalExtractedTransferProductsReturn<'_> {
    match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => {
            Ok(ExtractedTransferEmbeddedProducts {
                author_public_key: &v.author_envelope_public_key,
                recipient_public_key: &v.recipient_envelope_public_key,
                previous_envelope: &v.previous_envelope,
                new_envelope: &v.new_envelope,
            })
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => {
            Ok(ExtractedTransferEmbeddedProducts {
                author_public_key: &v.author_envelope_public_key,
                recipient_public_key: &v.recipient_envelope_public_key,
                previous_envelope: &v.previous_envelope,
                new_envelope: &v.new_envelope,
            })
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(_) => {
            Err(SchnorrVerifierError::StatementFormDisagreesWithRelation {
                expected_chained_transfer: true,
                statement_form,
            })
        }
    }
}

fn check_expected_public_key_slot(
    statement_form: DeliveryStatementFormDescriptor,
    slot: SchnorrContractStateSlot,
    expected_opt: Option<&EnvelopePublicKeyProduct>,
    embedded: &EnvelopePublicKeyProduct,
) -> InternalUnitReturn {
    if let Some(expected_pk) = expected_opt {
        let _ = expected_pk
            .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                accepted_form: statement_form.recipient_public_key_form(),
            })
            .map_err(SchnorrVerifierError::EnvelopeForms)?;
        if expected_pk != embedded {
            return Err(SchnorrVerifierError::ContractStateMismatch { slot });
        }
    }
    Ok(())
}

fn check_expected_envelope_slot(
    statement_form: DeliveryStatementFormDescriptor,
    slot: SchnorrContractStateSlot,
    expected_opt: Option<&EnvelopeProduct>,
    embedded: &EnvelopeProduct,
) -> InternalUnitReturn {
    if let Some(expected_env) = expected_opt {
        let _ = expected_env
            .decode_receipt(EnvelopeProductReceiptParams {
                accepted_form: statement_form.envelope_form(),
            })
            .map_err(SchnorrVerifierError::EnvelopeForms)?;
        if expected_env != embedded {
            return Err(SchnorrVerifierError::ContractStateMismatch { slot });
        }
    }
    Ok(())
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrVerifierCapability<P, H> {
    fn check_expected_context_slot(
        &self,
        expected_chained_transfer: bool,
        expected_context: Option<SchnorrStatementContext>,
        decoded_context: &SchnorrStatementContext,
    ) -> InternalUnitReturn {
        if let Some(expected_ctx) = expected_context {
            if !expected_ctx.verifier_form().uses_pairing_verifier() {
                return Err(SchnorrVerifierError::NonPairingVerifierForm {
                    verifier_form: expected_ctx.verifier_form(),
                });
            }
            if expected_chained_transfer
                && expected_ctx.purpose() == DeliveryPurpose::Grant
                && !expected_ctx.identity_scope().admits_holder_assisted_grant()
            {
                return Err(SchnorrVerifierError::HolderAssistedGrantRefusedForScope {
                    identity_scope: expected_ctx.identity_scope(),
                });
            }
            if !self.declaration.admits_statement_context(&expected_ctx) {
                return Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                    curve: self.declaration.curve(),
                    verifier_form: expected_ctx.verifier_form(),
                });
            }
            if expected_ctx.purpose().chains_previous_envelope_in_schnorr()
                != expected_chained_transfer
            {
                return Err(SchnorrVerifierError::RelationModeDisagreesWithPurpose {
                    expected_chained_transfer,
                    purpose: expected_ctx.purpose(),
                });
            }
            if *decoded_context != expected_ctx {
                return Err(SchnorrVerifierError::ContractStateMismatch {
                    slot: SchnorrContractStateSlot::StatementContext,
                });
            }
        }
        Ok(())
    }

    fn verify_mint_contract_state(
        &self,
        statement_form: DeliveryStatementFormDescriptor,
        decoded_context: &SchnorrStatementContext,
        embedded: &ExtractedMintEmbeddedProducts<'_>,
        expected: &SchnorrExpectedContractState<'_>,
    ) -> InternalUnitReturn {
        self.check_expected_context_slot(false, expected.expected_context, decoded_context)?;
        check_expected_public_key_slot(
            statement_form,
            SchnorrContractStateSlot::RecipientPublicKey,
            expected.expected_recipient_public_key,
            embedded.recipient_public_key,
        )?;
        check_expected_envelope_slot(
            statement_form,
            SchnorrContractStateSlot::NewDeliveredEnvelope,
            expected.expected_new_envelope,
            embedded.new_envelope,
        )
    }

    fn verify_transfer_contract_state(
        &self,
        statement_form: DeliveryStatementFormDescriptor,
        decoded_context: &SchnorrStatementContext,
        embedded: &ExtractedTransferEmbeddedProducts<'_>,
        expected: &SchnorrExpectedContractState<'_>,
    ) -> InternalUnitReturn {
        self.check_expected_context_slot(true, expected.expected_context, decoded_context)?;
        check_expected_public_key_slot(
            statement_form,
            SchnorrContractStateSlot::AuthorPublicKey,
            expected.expected_author_public_key,
            embedded.author_public_key,
        )?;
        check_expected_public_key_slot(
            statement_form,
            SchnorrContractStateSlot::RecipientPublicKey,
            expected.expected_recipient_public_key,
            embedded.recipient_public_key,
        )?;
        check_expected_envelope_slot(
            statement_form,
            SchnorrContractStateSlot::PreviousSettledEnvelope,
            expected.expected_previous_envelope,
            embedded.previous_envelope,
        )?;
        check_expected_envelope_slot(
            statement_form,
            SchnorrContractStateSlot::NewDeliveredEnvelope,
            expected.expected_new_envelope,
            embedded.new_envelope,
        )
    }

    pub(super) fn verify_mint_products_impl(
        &self,
        _params: VerifyMintProductsParams,
        payload: VerifyMintProductsPayload<'_, P::G1Element, P::G2Element>,
    ) -> VerifyMintReturn<P::G1Element, P::G2Element, P::Scalar> {
        let statement_form = payload.statement_product.form_descriptor();
        let verifier_form = statement_form.verifier_form();
        if !verifier_form.uses_pairing_verifier() {
            return Err(SchnorrVerifierError::NonPairingVerifierForm { verifier_form });
        }
        if !self.declaration.admits_verifier_form(verifier_form) {
            return Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form,
            });
        }
        if statement_form.chains_previous_envelope() {
            return Err(SchnorrVerifierError::StatementFormDisagreesWithRelation {
                expected_chained_transfer: false,
                statement_form,
            });
        }
        let expected_proof_form = statement_form.expected_proof_form();
        let actual_proof_form = payload.proof_product.form_descriptor();
        if actual_proof_form != expected_proof_form {
            return Err(SchnorrVerifierError::ProofFormDisagreesWithExpected {
                expected_form: expected_proof_form,
                actual_form: actual_proof_form,
            });
        }
        if payload
            .expected_contract_state
            .expected_author_public_key
            .is_some()
        {
            return Err(SchnorrVerifierError::UnexpectedChainedContractStateOnMint {
                slot: SchnorrContractStateSlot::AuthorPublicKey,
            });
        }
        if payload
            .expected_contract_state
            .expected_previous_envelope
            .is_some()
        {
            return Err(SchnorrVerifierError::UnexpectedChainedContractStateOnMint {
                slot: SchnorrContractStateSlot::PreviousSettledEnvelope,
            });
        }

        let decoded_statement = self
            .prover
            .decode_mint_statement_product(
                DecodeMintStatementProductParams {
                    expected_context: None,
                },
                DecodeMintStatementProductPayload {
                    anchor: payload.anchor,
                    statement_product: payload.statement_product,
                },
            )
            .map_err(SchnorrVerifierError::SchnorrProver)?;
        let statement_view = payload
            .statement_product
            .decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: statement_form,
            })
            .map_err(SchnorrVerifierError::DeliveryStatements)?;
        let embedded = extract_mint_embedded_products(statement_form, &statement_view)?;

        let decoded_proof_union = self.decode_proof_product_impl(
            DecodeSchnorrProofProductParams {
                accepted_form: Some(expected_proof_form),
            },
            DecodeSchnorrProofProductPayload {
                proof_product: payload.proof_product,
                expected_statement: Some(payload.statement_product),
            },
        )?;
        let decoded_proof = match decoded_proof_union {
            SchnorrDecodedProof::MintRelation(m) => m,
            SchnorrDecodedProof::ChainedTransfer(_) => {
                return Err(SchnorrVerifierError::ProofFormDisagreesWithExpected {
                    expected_form: expected_proof_form,
                    actual_form: actual_proof_form,
                });
            }
        };
        if decoded_proof.purpose != decoded_statement.context.purpose() {
            return Err(SchnorrVerifierError::PurposeDisagreement {
                expected_purpose: decoded_statement.context.purpose(),
                actual_purpose: decoded_proof.purpose,
            });
        }
        if decoded_proof.shared_t3_context_digest
            != decoded_statement.context.shared_t3_context_digest()
        {
            return Err(SchnorrVerifierError::SharedT3ContextDigestDisagreement);
        }

        self.verify_mint_contract_state(
            statement_form,
            &decoded_statement.context,
            &embedded,
            &payload.expected_contract_state,
        )?;

        self.verify_mint_material_impl(
            VerifyMintMaterialParams {
                expected_context: payload.expected_contract_state.expected_context,
            },
            VerifyMintMaterialPayload {
                anchor: payload.anchor,
                statement: &decoded_statement,
                proof: &decoded_proof,
            },
        )
    }

    pub(super) fn verify_transfer_products_impl(
        &self,
        _params: VerifyTransferProductsParams,
        payload: VerifyTransferProductsPayload<'_, P::G1Element, P::G2Element>,
    ) -> VerifyTransferReturn<P::G1Element, P::G2Element, P::Scalar> {
        let statement_form = payload.statement_product.form_descriptor();
        let verifier_form = statement_form.verifier_form();
        if !verifier_form.uses_pairing_verifier() {
            return Err(SchnorrVerifierError::NonPairingVerifierForm { verifier_form });
        }
        if !self.declaration.admits_verifier_form(verifier_form) {
            return Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form,
            });
        }
        if !statement_form.chains_previous_envelope() {
            return Err(SchnorrVerifierError::StatementFormDisagreesWithRelation {
                expected_chained_transfer: true,
                statement_form,
            });
        }
        let expected_proof_form = statement_form.expected_proof_form();
        let actual_proof_form = payload.proof_product.form_descriptor();
        if actual_proof_form != expected_proof_form {
            return Err(SchnorrVerifierError::ProofFormDisagreesWithExpected {
                expected_form: expected_proof_form,
                actual_form: actual_proof_form,
            });
        }

        let decoded_statement = self
            .prover
            .decode_transfer_statement_product(
                DecodeTransferStatementProductParams {
                    expected_context: None,
                },
                DecodeTransferStatementProductPayload {
                    anchor: payload.anchor,
                    statement_product: payload.statement_product,
                },
            )
            .map_err(SchnorrVerifierError::SchnorrProver)?;
        let statement_view = payload
            .statement_product
            .decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: statement_form,
            })
            .map_err(SchnorrVerifierError::DeliveryStatements)?;
        let embedded = extract_transfer_embedded_products(statement_form, &statement_view)?;

        let decoded_proof_union = self.decode_proof_product_impl(
            DecodeSchnorrProofProductParams {
                accepted_form: Some(expected_proof_form),
            },
            DecodeSchnorrProofProductPayload {
                proof_product: payload.proof_product,
                expected_statement: Some(payload.statement_product),
            },
        )?;
        let decoded_proof = match decoded_proof_union {
            SchnorrDecodedProof::ChainedTransfer(t) => t,
            SchnorrDecodedProof::MintRelation(_) => {
                return Err(SchnorrVerifierError::ProofFormDisagreesWithExpected {
                    expected_form: expected_proof_form,
                    actual_form: actual_proof_form,
                });
            }
        };
        if decoded_proof.purpose != decoded_statement.context.purpose() {
            return Err(SchnorrVerifierError::PurposeDisagreement {
                expected_purpose: decoded_statement.context.purpose(),
                actual_purpose: decoded_proof.purpose,
            });
        }
        if decoded_proof.shared_t3_context_digest
            != decoded_statement.context.shared_t3_context_digest()
        {
            return Err(SchnorrVerifierError::SharedT3ContextDigestDisagreement);
        }

        self.verify_transfer_contract_state(
            statement_form,
            &decoded_statement.context,
            &embedded,
            &payload.expected_contract_state,
        )?;

        self.verify_transfer_material_impl(
            VerifyTransferMaterialParams {
                expected_context: payload.expected_contract_state.expected_context,
            },
            VerifyTransferMaterialPayload {
                anchor: payload.anchor,
                statement: &decoded_statement,
                proof: &decoded_proof,
            },
        )
    }

    pub(super) fn verify_delivery_products_impl(
        &self,
        _params: VerifyDeliveryProductsParams,
        payload: VerifyDeliveryProductsPayload<'_, P::G1Element, P::G2Element>,
    ) -> VerifyDeliveryReturn<P::G1Element, P::G2Element, P::Scalar> {
        let statement_form = payload.statement_product.form_descriptor();
        let verifier_form = statement_form.verifier_form();
        if !verifier_form.uses_pairing_verifier() {
            return Err(SchnorrVerifierError::NonPairingVerifierForm { verifier_form });
        }
        if !self.declaration.admits_verifier_form(verifier_form) {
            return Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form,
            });
        }
        if statement_form.chains_previous_envelope() {
            self.verify_transfer_products_impl(
                VerifyTransferProductsParams,
                VerifyTransferProductsPayload {
                    anchor: payload.anchor,
                    statement_product: payload.statement_product,
                    proof_product: payload.proof_product,
                    expected_contract_state: payload.expected_contract_state,
                },
            )
            .map(SchnorrDeliveryVerificationReceipt::ChainedTransfer)
        } else {
            self.verify_mint_products_impl(
                VerifyMintProductsParams,
                VerifyMintProductsPayload {
                    anchor: payload.anchor,
                    statement_product: payload.statement_product,
                    proof_product: payload.proof_product,
                    expected_contract_state: payload.expected_contract_state,
                },
            )
            .map(SchnorrDeliveryVerificationReceipt::MintRelation)
        }
    }
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> ISchnorrVerifierCapability
    for SchnorrVerifierCapability<P, H>
{
    type Scalar = P::Scalar;
    type G1Element = P::G1Element;
    type G2Element = P::G2Element;

    fn suite_declaration(
        &self,
        _params: VerifierSuiteDeclarationParams,
        _payload: VerifierSuiteDeclarationPayload,
    ) -> SchnorrVerifierSuiteDeclaration {
        self.declaration
    }

    fn decode_verification_anchor(
        &self,
        params: VerifierDecodeAnchorParams,
        payload: VerifierDecodeAnchorPayload<'_>,
    ) -> VerifierDecodeAnchorReturn<Self::G1Element, Self::G2Element> {
        self.decode_verification_anchor_impl(params, payload)
    }

    fn decode_proof_product(
        &self,
        params: DecodeSchnorrProofProductParams,
        payload: DecodeSchnorrProofProductPayload<'_>,
    ) -> DecodeSchnorrProofProductReturn<Self::G2Element, Self::Scalar> {
        self.decode_proof_product_impl(params, payload)
    }

    fn verify_mint_material(
        &self,
        params: VerifyMintMaterialParams,
        payload: VerifyMintMaterialPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar>,
    ) -> VerifyMintReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.verify_mint_material_impl(params, payload)
    }

    fn verify_transfer_material(
        &self,
        params: VerifyTransferMaterialParams,
        payload: VerifyTransferMaterialPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar>,
    ) -> VerifyTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.verify_transfer_material_impl(params, payload)
    }

    fn verify_mint_products(
        &self,
        params: VerifyMintProductsParams,
        payload: VerifyMintProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> VerifyMintReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.verify_mint_products_impl(params, payload)
    }

    fn verify_transfer_products(
        &self,
        params: VerifyTransferProductsParams,
        payload: VerifyTransferProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> VerifyTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.verify_transfer_products_impl(params, payload)
    }

    fn verify_delivery_products(
        &self,
        params: VerifyDeliveryProductsParams,
        payload: VerifyDeliveryProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> VerifyDeliveryReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.verify_delivery_products_impl(params, payload)
    }
}
