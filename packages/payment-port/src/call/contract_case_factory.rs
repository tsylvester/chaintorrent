//! Deterministic case factory [`ContractCaseFactory`] building aligned `Fresh` settlement payloads and expectations for the contract runners in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingTokenConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettlementOutcomeRecordVersion, build_execution_stage_idempotency_key, build_fencing_token,
    build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveMintStatementViewOverrides,
    AlternativeDConjunctiveTransferStatementViewOverrides,
    ChainedSchnorrMintStatementViewOverrides, ChainedSchnorrTransferStatementViewOverrides,
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementCommonContext,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementView,
    RelatedDeliveryStatementProofPairOverrides, UnchainedLnp22StatementViewOverrides,
    build_alternative_d_conjunctive_mint_statement_view,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_chained_schnorr_mint_statement_view, build_chained_schnorr_transfer_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_related_delivery_statement_proof_pair, build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalViewOverrides,
    EvmUint256EntitlementViewOverrides, IntervalIndex, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, IntervalIndexViewOverrides, PaymentAssetId, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_deployment_id, build_entitlement_id, build_evm_bytes20_principal_view,
    build_evm_uint256_entitlement_view, build_interval_index, build_interval_index_view,
    build_principal_id, build_protocol_bytes64_entitlement_view,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, EvmSignedIntentViewOverrides, IntentActionKind,
    IntentNonceConstructorParamsOverrides, PqSignedIntentViewOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentView, build_evm_signed_intent_view, build_intent_nonce,
    build_pq_signed_intent_view, build_signed_intent_product,
};

use crate::declaration::{
    CheckedPaymentAmount, CreatePaymentLockRequest, ExpiryRefundTrigger,
    MIN_LOCK_EXPIRY_WINDOW_SECONDS, PAYMENT_LOCK_ID_BYTES, PaymentCallEnvelope, PaymentCallPayload,
    PaymentExecutionContext, PaymentFreshInput, PaymentFundingMode, PaymentInputFormDescriptor,
    PaymentLockId, PaymentLockIdConstructorParamsOverrides, PaymentOutputFormDescriptor,
    PublishedLockExpiryWindow, PublishedLockExpiryWindowConstructorParamsOverrides,
    RefundPaymentOnExpiryRequest, ReleasePaymentOnDeliveryRequest, build_payment_lock_id,
    build_published_lock_expiry_window,
};

pub(super) const CONTRACT_BASE_TIMESTAMP_SECONDS: u64 = 1_700_000_000;
const CONTRACT_DEFAULT_ISSUED_AT_MILLIS: u64 = 1_700_000_000_000;

pub(super) struct SubmittedCaseExpectation {
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) expected_output_form: PaymentOutputFormDescriptor,
    pub(super) lock_id: PaymentLockId,
    pub(super) payment_asset_id: PaymentAssetId,
    pub(super) amount: CheckedPaymentAmount,
    pub(super) buyer_principal: PrincipalId,
    pub(super) seller_principal: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) expiry_window: PublishedLockExpiryWindow,
    pub(super) old_interval: IntervalIndex,
    pub(super) new_interval: IntervalIndex,
    pub(super) refund_trigger: ExpiryRefundTrigger,
    pub(super) context: PaymentExecutionContext,
}

pub(super) struct BuiltFreshCase {
    pub(super) payload: PaymentCallPayload,
    pub(super) expectation: SubmittedCaseExpectation,
}

pub(super) struct FreshCaseRequest {
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) chain_id: Caip2ChainId,
    pub(super) payment_asset_id: PaymentAssetId,
    pub(super) amount: CheckedPaymentAmount,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) lock_id: Option<PaymentLockId>,
    pub(super) entitlement_id: Option<EntitlementId>,
    pub(super) expiry_duration_seconds: u64,
    pub(super) funding_mode: PaymentFundingMode,
    pub(super) observed_at_unix_seconds: u64,
}

struct DeliveryPairSpec<'a> {
    statement_form: DeliveryStatementFormDescriptor,
    principal_form: PrincipalIdFormDescriptor,
    chain_id: u64,
    buyer_principal: &'a PrincipalId,
    seller_principal: &'a PrincipalId,
    entitlement_id: &'a EntitlementId,
    use_cache: bool,
}

pub(super) struct ContractCaseFactory {
    sample_seed: u64,
    counter: u64,
    delivery_cache: BTreeMap<
        (
            DeliveryStatementFormDescriptor,
            PrincipalIdFormDescriptor,
            u64,
        ),
        (DeliveryStatementProduct, DeliveryProofProduct),
    >,
}

impl ContractCaseFactory {
    pub(super) fn new(sample_seed: u64) -> Self {
        Self {
            sample_seed,
            counter: 0,
            delivery_cache: BTreeMap::new(),
        }
    }

    fn next_counter(&mut self) -> u64 {
        let current = self.counter;
        self.counter = self.counter.wrapping_add(1);
        current
    }

    fn mix_bytes<const N: usize>(&mut self, salt: u8) -> [u8; N] {
        let seq = self.next_counter();
        let state = self
            .sample_seed
            .wrapping_add(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let le = state.to_le_bytes();
        let mut out = [0_u8; N];
        for (idx, byte) in out.iter_mut().enumerate() {
            let lane_idx = idx.checked_rem(8).unwrap_or(0);
            let lane = le[lane_idx];
            let step = u8::try_from(idx.checked_rem(251).unwrap_or(0)).unwrap_or(1);
            let mixed = lane.wrapping_add(salt).wrapping_add(step);
            *byte = mixed.max(1);
        }
        out
    }

    pub(super) fn next_lock_id(&mut self) -> PaymentLockId {
        let bytes = self.mix_bytes::<PAYMENT_LOCK_ID_BYTES>(0x41);
        build_payment_lock_id(PaymentLockIdConstructorParamsOverrides { bytes: Some(bytes) })
    }

    fn build_entitlement_with_view(
        form: EntitlementIdFormDescriptor,
        view: EntitlementIdView,
    ) -> EntitlementId {
        build_entitlement_id(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(view),
        })
    }

    fn default_intervals() -> (IntervalIndex, IntervalIndex) {
        let old = build_interval_index(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(0),
            })),
        });
        let new = build_interval_index(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(1),
            })),
        });
        (old, new)
    }

    pub(super) fn next_entitlement_id(
        &mut self,
        form: EntitlementIdFormDescriptor,
    ) -> EntitlementId {
        let view = match form {
            EntitlementIdFormDescriptor::EvmUint256 => {
                let bytes = self.mix_bytes::<EVM_UINT256_ENTITLEMENT_ID_BYTES>(0x33);
                EntitlementIdView::EvmUint256(build_evm_uint256_entitlement_view(
                    EvmUint256EntitlementViewOverrides { bytes: Some(bytes) },
                ))
            }
            EntitlementIdFormDescriptor::ProtocolBytes64 => {
                let bytes = self.mix_bytes::<BYTES64_IDENTIFIER_BYTES>(0x33);
                EntitlementIdView::ProtocolBytes64(build_protocol_bytes64_entitlement_view(
                    ProtocolBytes64EntitlementViewOverrides { bytes: Some(bytes) },
                ))
            }
        };
        Self::build_entitlement_with_view(form, view)
    }

    pub(super) fn next_context(
        &mut self,
        observed_at_unix_seconds: u64,
    ) -> PaymentExecutionContext {
        let seq = self.next_counter();
        let corr = self.mix_bytes::<CORRELATION_ID_BYTE_LENGTH>(0x51);
        let digest = self.mix_bytes::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(0x61);
        let fp = self.mix_bytes::<KEYED_DIGEST_BYTE_LENGTH>(0x71);
        let fencing_seq = seq.saturating_add(1).max(1);
        let issued_at = CONTRACT_DEFAULT_ISSUED_AT_MILLIS.saturating_add(seq);
        PaymentExecutionContext {
            idempotency_key: build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                    correlation_id: Some(corr),
                    stage_identity_digest: Some(digest),
                    issued_at_unix_millis: Some(issued_at),
                },
            ),
            fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(fencing_seq),
            }),
            input_fingerprint: build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides { bytes: Some(fp) })),
                },
            ),
            observed_at_unix_seconds,
        }
    }

    pub(super) fn build_principal(form: PrincipalIdFormDescriptor, fill: u8) -> PrincipalId {
        let byte = fill.max(1);
        let view = match form {
            PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdView::EvmBytes20(
                build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                    bytes: Some([byte; EVM_PRINCIPAL_ID_BYTES]),
                }),
            ),
            PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdView::ProtocolBytes64(
                build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                    bytes: Some([byte; BYTES64_IDENTIFIER_BYTES]),
                }),
            ),
        };
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(view),
        })
    }

    pub(super) fn build_entitlement(form: EntitlementIdFormDescriptor, fill: u8) -> EntitlementId {
        let byte = fill.max(1);
        let view = match form {
            EntitlementIdFormDescriptor::EvmUint256 => EntitlementIdView::EvmUint256(
                build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides {
                    bytes: Some([byte; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
                }),
            ),
            EntitlementIdFormDescriptor::ProtocolBytes64 => EntitlementIdView::ProtocolBytes64(
                build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                    bytes: Some([byte; BYTES64_IDENTIFIER_BYTES]),
                }),
            ),
        };
        Self::build_entitlement_with_view(form, view)
    }

    pub(super) fn build_signed_intent(
        &mut self,
        form: SignedIntentFormDescriptor,
        chain_id: u64,
        action_kind: IntentActionKind,
    ) -> SignedIntentProduct {
        let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
            counter: Some(self.next_counter()),
            ..Default::default()
        });
        let view = match form {
            SignedIntentFormDescriptor::EvmEip712 => SignedIntentView::EvmEip712(
                build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
                    chain_id: Some(chain_id),
                    action_kind: Some(action_kind),
                    intent_nonce: Some(nonce),
                    ..Default::default()
                }),
            ),
            SignedIntentFormDescriptor::PqNativeMlDsa87 => SignedIntentView::PqNativeMlDsa87(
                build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                    chain_id: Some(chain_id),
                    action_kind: Some(action_kind),
                    intent_nonce: Some(nonce),
                    ..Default::default()
                }),
            ),
        };
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(view),
        })
    }

    fn build_delivery_pair(
        &mut self,
        spec: &DeliveryPairSpec<'_>,
    ) -> (
        DeliveryStatementProduct,
        DeliveryProofProduct,
        IntervalIndex,
        IntervalIndex,
    ) {
        let purpose = if spec.statement_form.admits_purpose(DeliveryPurpose::Resale) {
            DeliveryPurpose::Resale
        } else {
            DeliveryPurpose::Mint
        };
        let (old_interval, positive_interval) = Self::default_intervals();
        let new_interval = if purpose == DeliveryPurpose::Resale {
            positive_interval
        } else {
            old_interval.clone()
        };
        let cache_key = (spec.statement_form, spec.principal_form, spec.chain_id);
        if spec.use_cache
            && let Some((stmt, proof)) = self.delivery_cache.get(&cache_key)
        {
            return (stmt.clone(), proof.clone(), old_interval, new_interval);
        }
        let contract = Self::build_principal(spec.principal_form, 0x31);
        let common =
            build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
                purpose: Some(purpose),
                chain_id: Some(spec.chain_id),
                entitlement_contract: Some(contract),
                source_entitlement: Some(spec.entitlement_id.clone()),
                target_entitlement: Some(spec.entitlement_id.clone()),
                old_interval: Some(old_interval.clone()),
                new_interval: Some(new_interval.clone()),
                author_principal: Some(spec.seller_principal.clone()),
                recipient_principal: Some(spec.buyer_principal.clone()),
                ..DeliveryStatementCommonContextOverrides::default()
            });
        let view = build_statement_view_for_form(spec.statement_form, common);
        let statement =
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(spec.statement_form),
                view: Some(view),
            });
        let pair = build_related_delivery_statement_proof_pair(
            RelatedDeliveryStatementProofPairOverrides {
                statement: Some(statement),
                proof: None,
            },
        );
        if spec.use_cache {
            let _ = self
                .delivery_cache
                .insert(cache_key, (pair.statement.clone(), pair.proof.clone()));
        }
        (pair.statement, pair.proof, old_interval, new_interval)
    }

    pub(super) fn build_fresh_case(&mut self, req: FreshCaseRequest) -> BuiltFreshCase {
        let lock_id = req.lock_id.unwrap_or_else(|| self.next_lock_id());
        let buyer_principal = Self::build_principal(req.input_form.principal_form(), 0x11);
        let seller_principal = Self::build_principal(req.input_form.principal_form(), 0x22);
        let use_delivery_cache = req.entitlement_id.is_none();
        let entitlement_id = req
            .entitlement_id
            .unwrap_or_else(|| Self::build_entitlement(req.input_form.entitlement_form(), 0x33));
        let expiry_duration = req
            .expiry_duration_seconds
            .max(MIN_LOCK_EXPIRY_WINDOW_SECONDS);
        let expiry_window = build_published_lock_expiry_window(
            PublishedLockExpiryWindowConstructorParamsOverrides {
                created_at_unix_seconds: Some(CONTRACT_BASE_TIMESTAMP_SECONDS),
                expires_at_unix_seconds: Some(
                    CONTRACT_BASE_TIMESTAMP_SECONDS.saturating_add(expiry_duration),
                ),
            },
        );
        let context = self.next_context(req.observed_at_unix_seconds);
        let expected_output_form = req
            .input_form
            .expected_output_form(req.outcome_record_version);
        let (default_old, default_new) = Self::default_intervals();

        let (fresh_input, old_interval, new_interval, refund_trigger) = match req.input_form {
            PaymentInputFormDescriptor::LockCreation {
                signed_intent_form, ..
            } => {
                let intent = self.build_signed_intent(
                    signed_intent_form,
                    req.chain_id.chain_id(),
                    IntentActionKind::Lock,
                );
                let lock_req = CreatePaymentLockRequest {
                    input_form: req.input_form,
                    lock_id,
                    payment_asset_id: req.payment_asset_id.clone(),
                    amount: req.amount,
                    funding_mode: req.funding_mode,
                    buyer_principal: buyer_principal.clone(),
                    seller_principal: seller_principal.clone(),
                    entitlement_id: entitlement_id.clone(),
                    deployment_id: build_deployment_id(
                        DeploymentIdConstructorParamsOverrides::default(),
                    ),
                    expiry_window,
                    buyer_signed_intent: intent,
                };
                (
                    PaymentFreshInput::Lock(lock_req),
                    default_old,
                    default_new,
                    ExpiryRefundTrigger::DeadlineLapsed,
                )
            }
            PaymentInputFormDescriptor::DeliveryRelease {
                principal_form,
                signed_intent_form,
                delivery_statement_form,
                ..
            } => {
                let (statement, proof, old_iv, new_iv) =
                    self.build_delivery_pair(&DeliveryPairSpec {
                        statement_form: delivery_statement_form,
                        principal_form,
                        chain_id: req.chain_id.chain_id(),
                        buyer_principal: &buyer_principal,
                        seller_principal: &seller_principal,
                        entitlement_id: &entitlement_id,
                        use_cache: use_delivery_cache,
                    });
                let intent = self.build_signed_intent(
                    signed_intent_form,
                    req.chain_id.chain_id(),
                    IntentActionKind::Deliver,
                );
                let release_req = ReleasePaymentOnDeliveryRequest {
                    input_form: req.input_form,
                    lock_id,
                    payment_asset_id: req.payment_asset_id.clone(),
                    amount: req.amount,
                    buyer_principal: buyer_principal.clone(),
                    seller_principal: seller_principal.clone(),
                    entitlement_id: entitlement_id.clone(),
                    old_interval: old_iv.clone(),
                    new_interval: new_iv.clone(),
                    delivery_statement: statement,
                    delivery_proof: proof,
                    release_signed_intent: intent,
                };
                (
                    PaymentFreshInput::Release(release_req),
                    old_iv,
                    new_iv,
                    ExpiryRefundTrigger::DeadlineLapsed,
                )
            }
            PaymentInputFormDescriptor::ExpiryRefund {
                signed_intent_form,
                refund_trigger,
                ..
            } => {
                let intent = self.build_signed_intent(
                    signed_intent_form,
                    req.chain_id.chain_id(),
                    IntentActionKind::WithdrawLapsedLock,
                );
                let refund_req = RefundPaymentOnExpiryRequest {
                    input_form: req.input_form,
                    lock_id,
                    payment_asset_id: req.payment_asset_id.clone(),
                    amount: req.amount,
                    buyer_principal: buyer_principal.clone(),
                    seller_principal: seller_principal.clone(),
                    entitlement_id: entitlement_id.clone(),
                    refund_trigger,
                    observed_at_unix_seconds: req.observed_at_unix_seconds,
                    refund_signed_intent: intent,
                };
                (
                    PaymentFreshInput::Refund(refund_req),
                    default_old,
                    default_new,
                    refund_trigger,
                )
            }
        };

        BuiltFreshCase {
            payload: PaymentCallPayload {
                context,
                envelope: PaymentCallEnvelope::Fresh(Box::new(fresh_input)),
            },
            expectation: SubmittedCaseExpectation {
                input_form: req.input_form,
                expected_output_form,
                lock_id,
                payment_asset_id: req.payment_asset_id,
                amount: req.amount,
                buyer_principal,
                seller_principal,
                entitlement_id,
                expiry_window,
                old_interval,
                new_interval,
                refund_trigger,
                context,
            },
        }
    }
}

fn build_statement_view_for_form(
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
