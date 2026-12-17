//! Delivery-statement receipt decoding (`decode_mint_statement_product`, `decode_transfer_statement_product`) for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::IPairingCapability;
use protocol_products::delivery_statements::{
    DeliveryStatementCommonContext, DeliveryStatementProduct, DeliveryStatementReceiptParams,
    DeliveryStatementView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor,
    CompatibilitySuiteIdReceiptParams, EntitlementIdReceiptParams, EntitlementIdView,
    IntervalIndexReceiptParams, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
    PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductReceiptParams, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, EnvelopeView,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};

use crate::elgamal_envelope::{
    DecodeEnvelopeProductParams, DecodeEnvelopeProductPayload, DecodePublicKeyProductParams,
    DecodePublicKeyProductPayload, IElGamalEnvelopeCapability,
};

use super::interface::{
    InternalProverReturn, InternalUnitReturn, SchnorrAssetRootScheme, SchnorrEntitlementBytes,
    SchnorrIdentityScope, SchnorrPqAnchorScheme, SchnorrPrincipalBytes, SchnorrStatementContext,
    SchnorrStatementContextConstructorParams,
};
use super::interface_capability::{
    DecodeMintStatementProductParams, DecodeMintStatementProductPayload,
    DecodeMintStatementProductReturn, DecodeTransferStatementProductParams,
    DecodeTransferStatementProductPayload, DecodeTransferStatementProductReturn,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrEnvelopePoints, SchnorrMintStatementMaterial, SchnorrProverCapability,
    SchnorrPublicKeyPoints, SchnorrTransferStatementMaterial, SchnorrVerificationAnchor,
};

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    fn precheck_statement_decode(
        &self,
        expected_chained_transfer: bool,
        expected_context: Option<SchnorrStatementContext>,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
        statement_product: &DeliveryStatementProduct,
    ) -> InternalUnitReturn {
        let stmt_form = statement_product.form_descriptor();
        let stmt_vf = stmt_form.verifier_form();
        if !stmt_vf.uses_pairing_verifier() {
            return Err(SchnorrProverError::NonPairingVerifierForm {
                verifier_form: stmt_vf,
            });
        }
        if !self.declaration.admits_verifier_form(stmt_vf) {
            return Err(SchnorrProverError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form: stmt_vf,
            });
        }
        if let Some(expected_ctx) = expected_context {
            if !expected_ctx.verifier_form().uses_pairing_verifier() {
                return Err(SchnorrProverError::NonPairingVerifierForm {
                    verifier_form: expected_ctx.verifier_form(),
                });
            }
            if !self.declaration.admits_statement_context(&expected_ctx) {
                return Err(SchnorrProverError::VerifierFormIncompatibleWithCurve {
                    curve: self.declaration.curve(),
                    verifier_form: expected_ctx.verifier_form(),
                });
            }
            if expected_ctx.purpose().chains_previous_envelope_in_schnorr()
                != expected_chained_transfer
            {
                return Err(SchnorrProverError::RelationModeDisagreesWithPurpose {
                    expected_chained_transfer,
                    purpose: expected_ctx.purpose(),
                });
            }
            if anchor.verifier_form != expected_ctx.verifier_form() {
                return Err(SchnorrProverError::VerifierFormDisagreement {
                    expected_form: expected_ctx.verifier_form(),
                    actual_form: anchor.verifier_form,
                });
            }
            if anchor.identity_scope != expected_ctx.identity_scope() {
                return Err(SchnorrProverError::IdentityScopeDisagreement {
                    expected_scope: expected_ctx.identity_scope(),
                    actual_scope: anchor.identity_scope,
                });
            }
            if anchor.parameter_set_digest_bytes != expected_ctx.parameter_set_digest_bytes() {
                return Err(SchnorrProverError::ParameterSetDigestDisagreement);
            }
        }

        self.validate_anchor_hygiene(anchor)?;
        if anchor.verifier_form != stmt_vf {
            return Err(SchnorrProverError::VerifierFormDisagreement {
                expected_form: stmt_vf,
                actual_form: anchor.verifier_form,
            });
        }
        let stmt_scope =
            SchnorrIdentityScope::from_credential_identity_scope(stmt_form.identity_scope());
        if anchor.identity_scope != stmt_scope {
            return Err(SchnorrProverError::IdentityScopeDisagreement {
                expected_scope: stmt_scope,
                actual_scope: anchor.identity_scope,
            });
        }
        Ok(())
    }

    fn reconstruct_statement_context(
        view: &DeliveryStatementView,
        previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    ) -> InternalProverReturn<SchnorrStatementContext> {
        let common: &DeliveryStatementCommonContext = view.common();
        let suite_id_bytes = common
            .suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .bytes;
        let decode_principal =
            |p: &protocol_products::deployment_identity::PrincipalId| -> InternalProverReturn<SchnorrPrincipalBytes> {
                match p
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: p.form_descriptor(),
                    })
                    .map_err(SchnorrProverError::DeploymentIdentity)?
                {
                    PrincipalIdView::EvmBytes20(v) => Ok(SchnorrPrincipalBytes::Evm20(v.bytes)),
                    PrincipalIdView::ProtocolBytes64(v) => {
                        Ok(SchnorrPrincipalBytes::Protocol64(v.bytes))
                    }
                }
            };
        let decode_entitlement =
            |e: &protocol_products::deployment_identity::EntitlementId| -> InternalProverReturn<SchnorrEntitlementBytes> {
                match e
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: e.form_descriptor(),
                    })
                    .map_err(SchnorrProverError::DeploymentIdentity)?
                {
                    EntitlementIdView::EvmUint256(v) => {
                        Ok(SchnorrEntitlementBytes::EvmUint256(v.bytes))
                    }
                    EntitlementIdView::ProtocolBytes64(v) => {
                        Ok(SchnorrEntitlementBytes::Protocol64(v.bytes))
                    }
                }
            };

        let entitlement_contract = decode_principal(&common.entitlement_contract)?;
        let author_principal = decode_principal(&common.author_principal)?;
        let recipient_principal = decode_principal(&common.recipient_principal)?;
        let asset_root_scheme =
            SchnorrAssetRootScheme::from_commitment_scheme_id(common.asset_root.scheme_id());
        let asset_root_bytes = common.asset_root.to_bytes();
        let parameter_set_digest_bytes = common
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .bytes;
        let source_entitlement = decode_entitlement(&common.source_entitlement)?;
        let target_entitlement = decode_entitlement(&common.target_entitlement)?;
        let old_interval = common
            .old_interval
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: common.old_interval.form_descriptor(),
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .interval;
        let new_interval = common
            .new_interval
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: common.new_interval.form_descriptor(),
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .interval;

        let pq_view = common
            .recipient_pq_key_commitment
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            })
            .map_err(SchnorrProverError::KeyCommitment)?;
        let (pq_scheme_id, recipient_pq_key_commitment_bytes) = match pq_view {
            PqKeyCommitmentView::InitialAnchor(v) => (v.scheme_id, v.commitment),
            PqKeyCommitmentView::RotationGuarded(v) => (v.scheme_id, v.new_commitment),
        };
        let pq_anchor_scheme = SchnorrPqAnchorScheme::try_from_signature_scheme_id(pq_scheme_id)?;

        SchnorrStatementContext::try_new(SchnorrStatementContextConstructorParams {
            verifier_form: view.verifier_form(),
            identity_scope: SchnorrIdentityScope::from_credential_identity_scope(
                view.identity_scope(),
            ),
            purpose: common.purpose,
            suite_id_bytes,
            chain_id: common.chain_id,
            entitlement_contract,
            asset_root_scheme,
            asset_root_bytes,
            parameter_set_digest_bytes,
            source_entitlement,
            target_entitlement,
            old_interval,
            new_interval,
            author_principal,
            recipient_principal,
            pq_anchor_scheme,
            recipient_pq_key_commitment_bytes,
            expiry_unix_seconds: common.expiry_unix_seconds,
            shared_t3_context_digest: view.shared_t3_context_digest(),
            previous_envelope_digest,
        })
    }

    fn decode_embedded_public_key(
        &self,
        context: &SchnorrStatementContext,
        common: &DeliveryStatementCommonContext,
        pk_product: &EnvelopePublicKeyProduct,
    ) -> InternalProverReturn<SchnorrPublicKeyPoints<P::G1Element, P::G2Element>> {
        let accepted_form = context
            .expected_statement_form()
            .recipient_public_key_form();
        let pk_view = pk_product
            .decode_receipt(EnvelopePublicKeyProductReceiptParams { accepted_form })
            .map_err(SchnorrProverError::EnvelopeForms)?;
        let pk_suite_matches = match &pk_view {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => v.suite_id == common.suite_id,
            EnvelopePublicKeyView::ElGamalBn254Recipient(v) => v.suite_id == common.suite_id,
            EnvelopePublicKeyView::AlternativeDDualRecipient(v) => v.suite_id == common.suite_id,
            EnvelopePublicKeyView::ModuleLweCat5Recipient(v)
            | EnvelopePublicKeyView::ModuleLweCat3Recipient(v) => v.suite_id == common.suite_id,
            EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
            | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => false,
        };
        if !pk_suite_matches {
            return Err(SchnorrProverError::SuiteIdDisagreement);
        }
        let material = self
            .elgamal
            .decode_public_key_product(
                DecodePublicKeyProductParams {
                    expected_algebra: context.envelope_algebra(),
                },
                DecodePublicKeyProductPayload {
                    public_key_product: pk_product,
                },
            )
            .map_err(SchnorrProverError::ElGamalEnvelope)?;
        Ok(SchnorrPublicKeyPoints::from(&material))
    }

    fn decode_embedded_envelope(
        &self,
        context: &SchnorrStatementContext,
        common: &DeliveryStatementCommonContext,
        env_product: &EnvelopeProduct,
    ) -> InternalProverReturn<SchnorrEnvelopePoints<P::G1Element, P::G2Element>> {
        let accepted_form = context.expected_statement_form().envelope_form();
        let env_view = env_product
            .decode_receipt(EnvelopeProductReceiptParams { accepted_form })
            .map_err(SchnorrProverError::EnvelopeForms)?;
        let digest_matches = match &env_view {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
            | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => {
                v.parameter_set_digest == common.parameter_set_digest
            }
            EnvelopeView::BonehBoyenBn254AssetElGamal(v)
            | EnvelopeView::BonehBoyenBn254EntitlementElGamal(v) => {
                v.parameter_set_digest == common.parameter_set_digest
            }
            EnvelopeView::AlternativeDDualEntitlement(v) => {
                v.parameter_set_digest == common.parameter_set_digest
            }
            EnvelopeView::C12MpCat5AssetMlwe(v) | EnvelopeView::C12MpCat3AssetMlwe(v) => {
                v.parameter_set_digest == common.parameter_set_digest
            }
            EnvelopeView::MlKem1024PairwiseSecretSync(_)
            | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => false,
        };
        if !digest_matches {
            return Err(SchnorrProverError::ParameterSetDigestDisagreement);
        }
        let material = self
            .elgamal
            .decode_envelope_product(
                DecodeEnvelopeProductParams {
                    envelope_algebra: context.envelope_algebra(),
                    expected_credential_form: context.credential_form(),
                },
                DecodeEnvelopeProductPayload {
                    envelope_product: env_product,
                },
            )
            .map_err(SchnorrProverError::ElGamalEnvelope)?;
        Ok(SchnorrEnvelopePoints::from(&material))
    }

    pub(super) fn decode_mint_statement_product_impl(
        &self,
        params: DecodeMintStatementProductParams,
        payload: DecodeMintStatementProductPayload<'_, P::G1Element, P::G2Element>,
    ) -> DecodeMintStatementProductReturn<P::G1Element, P::G2Element> {
        self.precheck_statement_decode(
            false,
            params.expected_context,
            payload.anchor,
            payload.statement_product,
        )?;
        let stmt_form = payload.statement_product.form_descriptor();
        let view = payload
            .statement_product
            .decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: stmt_form,
            })
            .map_err(SchnorrProverError::DeliveryStatements)?;
        if view.purpose().chains_previous_envelope_in_schnorr() {
            return Err(SchnorrProverError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: false,
                purpose: view.purpose(),
            });
        }
        let (recipient_pk_prod, new_env_prod) = match &view {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
            | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
            | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
            | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => {
                (&v.recipient_envelope_public_key, &v.new_envelope)
            }
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
            | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => {
                (&v.recipient_envelope_public_key, &v.new_envelope)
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
                return Err(SchnorrProverError::StatementContextDisagreesWithProduct);
            }
        };

        let context = Self::reconstruct_statement_context(&view, None)?;
        if context.credential_form() != view.credential_form() {
            return Err(SchnorrProverError::CredentialFormDisagreement {
                expected_form: context.credential_form(),
                actual_form: view.credential_form(),
            });
        }
        if context.expected_statement_form() != view.form_descriptor() {
            return Err(SchnorrProverError::StatementContextDisagreesWithProduct);
        }
        if context.parameter_set_digest_bytes() != payload.anchor.parameter_set_digest_bytes {
            return Err(SchnorrProverError::ParameterSetDigestDisagreement);
        }
        if let Some(expected_ctx) = params.expected_context
            && context != expected_ctx
        {
            return Err(SchnorrProverError::StatementContextDisagreesWithProduct);
        }

        let recipient_public_key =
            self.decode_embedded_public_key(&context, view.common(), recipient_pk_prod)?;
        let new_envelope = self.decode_embedded_envelope(&context, view.common(), new_env_prod)?;

        Ok(SchnorrMintStatementMaterial {
            context,
            recipient_public_key,
            new_envelope,
        })
    }

    pub(super) fn decode_transfer_statement_product_impl(
        &self,
        params: DecodeTransferStatementProductParams,
        payload: DecodeTransferStatementProductPayload<'_, P::G1Element, P::G2Element>,
    ) -> DecodeTransferStatementProductReturn<P::G1Element, P::G2Element> {
        self.precheck_statement_decode(
            true,
            params.expected_context,
            payload.anchor,
            payload.statement_product,
        )?;
        let stmt_form = payload.statement_product.form_descriptor();
        let view = payload
            .statement_product
            .decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: stmt_form,
            })
            .map_err(SchnorrProverError::DeliveryStatements)?;
        if !view.purpose().chains_previous_envelope_in_schnorr() {
            return Err(SchnorrProverError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: true,
                purpose: view.purpose(),
            });
        }
        let (author_pk_prod, recipient_pk_prod, prev_digest, prev_env_prod, new_env_prod) =
            match &view {
                DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
                | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
                | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
                | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => (
                    &v.author_envelope_public_key,
                    &v.recipient_envelope_public_key,
                    v.previous_envelope_digest,
                    &v.previous_envelope,
                    &v.new_envelope,
                ),
                DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
                | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => (
                    &v.author_envelope_public_key,
                    &v.recipient_envelope_public_key,
                    v.previous_envelope_digest,
                    &v.previous_envelope,
                    &v.new_envelope,
                ),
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
                    return Err(SchnorrProverError::StatementContextDisagreesWithProduct);
                }
            };

        let context = Self::reconstruct_statement_context(&view, Some(prev_digest))?;
        if context.credential_form() != view.credential_form() {
            return Err(SchnorrProverError::CredentialFormDisagreement {
                expected_form: context.credential_form(),
                actual_form: view.credential_form(),
            });
        }
        if context.expected_statement_form() != view.form_descriptor() {
            return Err(SchnorrProverError::StatementContextDisagreesWithProduct);
        }
        if context.parameter_set_digest_bytes() != payload.anchor.parameter_set_digest_bytes {
            return Err(SchnorrProverError::ParameterSetDigestDisagreement);
        }
        if let Some(expected_ctx) = params.expected_context
            && context != expected_ctx
        {
            return Err(SchnorrProverError::StatementContextDisagreesWithProduct);
        }
        if prev_env_prod == new_env_prod {
            return Err(SchnorrProverError::UnchangedChainedEnvelope);
        }

        let author_public_key =
            self.decode_embedded_public_key(&context, view.common(), author_pk_prod)?;
        let recipient_public_key =
            self.decode_embedded_public_key(&context, view.common(), recipient_pk_prod)?;
        let previous_envelope =
            self.decode_embedded_envelope(&context, view.common(), prev_env_prod)?;
        let new_envelope = self.decode_embedded_envelope(&context, view.common(), new_env_prod)?;
        if previous_envelope == new_envelope {
            return Err(SchnorrProverError::UnchangedChainedEnvelope);
        }

        Ok(SchnorrTransferStatementMaterial {
            context,
            author_public_key,
            recipient_public_key,
            previous_envelope_digest: prev_digest,
            previous_envelope,
            new_envelope,
        })
    }
}
