//! Settlement payload and delivery statement/proof builders for [`super::contract_runner`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveMintStatementViewOverrides,
    AlternativeDConjunctiveTransferStatementViewOverrides,
    ChainedSchnorrMintStatementViewOverrides, ChainedSchnorrTransferStatementViewOverrides,
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryPurpose,
    DeliveryStatementCommonContext, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementView, RelatedDeliveryStatementProofPairOverrides,
    UnchainedLnp22StatementViewOverrides, arb_malformed_delivery_proof_product,
    build_alternative_d_conjunctive_mint_statement_view,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_chained_schnorr_mint_statement_view, build_chained_schnorr_transfer_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_related_delivery_statement_proof_pair, build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, EntitlementId, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexViewOverrides, PaymentAssetId, PrincipalId, PrincipalIdFormDescriptor,
    build_deployment_id, build_interval_index, build_interval_index_view,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    CheckedPaymentAmount, CreatePaymentLockRequest, ExpiryRefundTrigger,
    MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentCallEnvelope, PaymentCallPayload,
    PaymentExecutionContext, PaymentFreshInput, PaymentFundingMode, PaymentInputFormDescriptor,
    PaymentLockId, PublishedLockExpiryWindow, PublishedLockExpiryWindowConstructorParamsOverrides,
    RefundPaymentOnExpiryRequest, ReleasePaymentOnDeliveryRequest,
    build_published_lock_expiry_window,
};

use super::contract_helpers::{ContractFixtureGen, principal_for_form};

pub(super) struct LockPayloadSpec {
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) lock_id: PaymentLockId,
    pub(super) asset: PaymentAssetId,
    pub(super) amount: CheckedPaymentAmount,
    pub(super) buyer: PrincipalId,
    pub(super) seller: PrincipalId,
    pub(super) entitlement: EntitlementId,
    pub(super) created_at: u64,
    pub(super) duration_seconds: u64,
    pub(super) chain_id: u64,
    pub(super) context: PaymentExecutionContext,
    pub(super) nonce_override: Option<u64>,
    pub(super) sig_fill: u8,
}

pub(super) fn make_lock_payload(
    spec: LockPayloadSpec,
    fixtures: &mut ContractFixtureGen,
) -> PaymentCallPayload {
    let duration = spec.duration_seconds.max(MIN_LOCK_EXPIRY_WINDOW_SECONDS);
    let expiry_window: PublishedLockExpiryWindow =
        build_published_lock_expiry_window(PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(spec.created_at),
            expires_at_unix_seconds: Some(spec.created_at.saturating_add(duration)),
        });
    let intent = fixtures.build_signed_intent(
        spec.input_form.signed_intent_form(),
        spec.chain_id,
        IntentActionKind::Lock,
        spec.nonce_override,
        spec.sig_fill,
    );
    PaymentCallPayload {
        context: spec.context,
        envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Lock(
            CreatePaymentLockRequest {
                input_form: spec.input_form,
                lock_id: spec.lock_id,
                payment_asset_id: spec.asset,
                amount: spec.amount,
                funding_mode: PaymentFundingMode::BuyerSelfFunded,
                buyer_principal: spec.buyer,
                seller_principal: spec.seller,
                entitlement_id: spec.entitlement,
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
                expiry_window,
                buyer_signed_intent: intent,
            },
        ))),
    }
}

pub(super) struct ReleasePayloadSpec {
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) lock_id: PaymentLockId,
    pub(super) asset: PaymentAssetId,
    pub(super) amount: CheckedPaymentAmount,
    pub(super) buyer: PrincipalId,
    pub(super) seller: PrincipalId,
    pub(super) entitlement: EntitlementId,
    pub(super) chain_id: u64,
    pub(super) context: PaymentExecutionContext,
    pub(super) nonce_override: Option<u64>,
    pub(super) sig_fill: u8,
    pub(super) corrupt_proof: bool,
}

struct DeliveryPairBuildParams<'a> {
    stmt_form: DeliveryStatementFormDescriptor,
    proof_form: DeliveryProofFormDescriptor,
    principal_form: PrincipalIdFormDescriptor,
    chain_id: u64,
    buyer: &'a PrincipalId,
    seller: &'a PrincipalId,
    entitlement: &'a EntitlementId,
}

fn build_delivery_statement_and_proof(
    p: DeliveryPairBuildParams<'_>,
) -> (
    DeliveryStatementProduct,
    DeliveryProofProduct,
    IntervalIndex,
    IntervalIndex,
) {
    let purpose = if p.stmt_form.admits_purpose(DeliveryPurpose::Resale) {
        DeliveryPurpose::Resale
    } else {
        DeliveryPurpose::Mint
    };
    let old_iv = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(0),
        })),
    });
    let new_iv = if purpose == DeliveryPurpose::Resale {
        build_interval_index(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(1),
            })),
        })
    } else {
        old_iv.clone()
    };
    let common = build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
        purpose: Some(purpose),
        chain_id: Some(p.chain_id),
        entitlement_contract: Some(principal_for_form(p.principal_form, 0x31)),
        source_entitlement: Some(p.entitlement.clone()),
        target_entitlement: Some(p.entitlement.clone()),
        old_interval: Some(old_iv.clone()),
        new_interval: Some(new_iv.clone()),
        author_principal: Some(p.seller.clone()),
        recipient_principal: Some(p.buyer.clone()),
        ..Default::default()
    });
    let view = build_statement_view(p.stmt_form, common);
    let statement = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(p.stmt_form),
        view: Some(view),
    });
    let pair =
        build_related_delivery_statement_proof_pair(RelatedDeliveryStatementProofPairOverrides {
            statement: Some(statement),
            proof: None,
        });
    let _ = p.proof_form;
    (pair.statement, pair.proof, old_iv, new_iv)
}

pub(super) fn make_release_payload(
    spec: ReleasePayloadSpec,
    fixtures: &mut ContractFixtureGen,
) -> PaymentCallPayload {
    let (stmt_form, proof_form) = match spec.input_form {
        PaymentInputFormDescriptor::DeliveryRelease {
            delivery_statement_form,
            delivery_proof_form,
            ..
        } => (delivery_statement_form, delivery_proof_form),
        PaymentInputFormDescriptor::LockCreation { .. }
        | PaymentInputFormDescriptor::ExpiryRefund { .. } => (
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        ),
    };
    let (statement, mut proof, old_iv, new_iv) =
        build_delivery_statement_and_proof(DeliveryPairBuildParams {
            stmt_form,
            proof_form,
            principal_form: spec.input_form.principal_form(),
            chain_id: spec.chain_id,
            buyer: &spec.buyer,
            seller: &spec.seller,
            entitlement: &spec.entitlement,
        });
    if spec.corrupt_proof {
        let mut seed_bytes = [0_u8; 32];
        let le = fixtures.next_seq().to_le_bytes();
        for chunk in seed_bytes.as_chunks_mut::<8>().0 {
            *chunk = le;
        }
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
        let mut runner = TestRunner::new_with_rng(Config::default(), rng);
        if let Ok(tree) = arb_malformed_delivery_proof_product(proof_form).new_tree(&mut runner) {
            proof = tree.current();
        }
    }
    let intent = fixtures.build_signed_intent(
        spec.input_form.signed_intent_form(),
        spec.chain_id,
        IntentActionKind::Deliver,
        spec.nonce_override,
        spec.sig_fill,
    );
    PaymentCallPayload {
        context: spec.context,
        envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Release(
            ReleasePaymentOnDeliveryRequest {
                input_form: spec.input_form,
                lock_id: spec.lock_id,
                payment_asset_id: spec.asset,
                amount: spec.amount,
                buyer_principal: spec.buyer,
                seller_principal: spec.seller,
                entitlement_id: spec.entitlement,
                old_interval: old_iv,
                new_interval: new_iv,
                delivery_statement: statement,
                delivery_proof: proof,
                release_signed_intent: intent,
            },
        ))),
    }
}

pub(super) struct RefundPayloadSpec {
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) lock_id: PaymentLockId,
    pub(super) asset: PaymentAssetId,
    pub(super) amount: CheckedPaymentAmount,
    pub(super) buyer: PrincipalId,
    pub(super) seller: PrincipalId,
    pub(super) entitlement: EntitlementId,
    pub(super) trigger: ExpiryRefundTrigger,
    pub(super) observed_at_unix_seconds: u64,
    pub(super) chain_id: u64,
    pub(super) context: PaymentExecutionContext,
}

pub(super) fn make_refund_payload(
    spec: RefundPayloadSpec,
    fixtures: &mut ContractFixtureGen,
) -> PaymentCallPayload {
    let intent = fixtures.build_signed_intent(
        spec.input_form.signed_intent_form(),
        spec.chain_id,
        IntentActionKind::WithdrawLapsedLock,
        None,
        0x68,
    );
    PaymentCallPayload {
        context: spec.context,
        envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Refund(
            RefundPaymentOnExpiryRequest {
                input_form: spec.input_form,
                lock_id: spec.lock_id,
                payment_asset_id: spec.asset,
                amount: spec.amount,
                buyer_principal: spec.buyer,
                seller_principal: spec.seller,
                entitlement_id: spec.entitlement,
                refund_trigger: spec.trigger,
                observed_at_unix_seconds: spec.observed_at_unix_seconds,
                refund_signed_intent: intent,
            },
        ))),
    }
}

fn build_statement_view(
    statement_form: DeliveryStatementFormDescriptor,
    common: DeliveryStatementCommonContext,
) -> DeliveryStatementView {
    use DeliveryStatementFormDescriptor as D;
    use DeliveryStatementView as V;
    let vf = Some(statement_form.verifier_form());
    let cf = Some(statement_form.credential_form());
    let cm = Some(common);
    let mint = || {
        build_chained_schnorr_mint_statement_view(ChainedSchnorrMintStatementViewOverrides {
            verifier_form: vf,
            credential_form: cf,
            common: cm.clone(),
            ..Default::default()
        })
    };
    let xfer = || {
        build_chained_schnorr_transfer_statement_view(
            ChainedSchnorrTransferStatementViewOverrides {
                verifier_form: vf,
                credential_form: cf,
                common: cm.clone(),
                ..Default::default()
            },
        )
    };
    let lnp22 = || {
        build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
            verifier_form: vf,
            common: cm.clone(),
            ..Default::default()
        })
    };
    let alt_m = || {
        build_alternative_d_conjunctive_mint_statement_view(
            AlternativeDConjunctiveMintStatementViewOverrides {
                verifier_form: vf,
                common: cm.clone(),
                ..Default::default()
            },
        )
    };
    let alt_t = || {
        build_alternative_d_conjunctive_transfer_statement_view(
            AlternativeDConjunctiveTransferStatementViewOverrides {
                verifier_form: vf,
                common: cm.clone(),
                ..Default::default()
            },
        )
    };
    match statement_form {
        D::ChainedSchnorrBls12_381AssetMint => V::ChainedSchnorrBls12_381AssetMint(mint()),
        D::ChainedSchnorrBls12_381AssetTransfer => V::ChainedSchnorrBls12_381AssetTransfer(xfer()),
        D::ChainedSchnorrBls12_381EntitlementMint => {
            V::ChainedSchnorrBls12_381EntitlementMint(mint())
        }
        D::ChainedSchnorrBls12_381EntitlementTransfer => {
            V::ChainedSchnorrBls12_381EntitlementTransfer(xfer())
        }
        D::ChainedSchnorrBn254AssetMint => V::ChainedSchnorrBn254AssetMint(mint()),
        D::ChainedSchnorrBn254AssetTransfer => V::ChainedSchnorrBn254AssetTransfer(xfer()),
        D::ChainedSchnorrBn254EntitlementMint => V::ChainedSchnorrBn254EntitlementMint(mint()),
        D::ChainedSchnorrBn254EntitlementTransfer => {
            V::ChainedSchnorrBn254EntitlementTransfer(xfer())
        }
        D::UnchainedLnp22Cat5RegimeBAsset => V::UnchainedLnp22Cat5RegimeBAsset(lnp22()),
        D::UnchainedLnp22Cat5RegimeAAsset => V::UnchainedLnp22Cat5RegimeAAsset(lnp22()),
        D::AlternativeDConjunctiveRegimeBMint => V::AlternativeDConjunctiveRegimeBMint(alt_m()),
        D::AlternativeDConjunctiveRegimeBTransfer => {
            V::AlternativeDConjunctiveRegimeBTransfer(alt_t())
        }
        D::AlternativeDConjunctiveRegimeAMint => V::AlternativeDConjunctiveRegimeAMint(alt_m()),
        D::AlternativeDConjunctiveRegimeATransfer => {
            V::AlternativeDConjunctiveRegimeATransfer(alt_t())
        }
        D::UnchainedLnp22Cat3RegimeBAsset => V::UnchainedLnp22Cat3RegimeBAsset(lnp22()),
        D::UnchainedLnp22Cat3RegimeAAsset => V::UnchainedLnp22Cat3RegimeAAsset(lnp22()),
    }
}
