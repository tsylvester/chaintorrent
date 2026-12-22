//! Shared fixture construction, subject-preparation, driver-call, and refusal-assertion helpers for [`super::contract_runner`].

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
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalViewOverrides,
    EvmUint256EntitlementViewOverrides, PaymentAssetId, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdView, PaymentAssetKindIdentifier, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_caip19_payment_asset_view, build_entitlement_id, build_evm_bytes20_principal_view,
    build_evm_uint256_entitlement_view, build_payment_asset_id, build_principal_id,
    build_protocol_bytes64_entitlement_view, build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, EvmSignedIntentViewOverrides, IntentActionKind,
    IntentNonceConstructorParamsOverrides, PqSignedIntentViewOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentView, build_evm_signed_intent_view, build_intent_nonce,
    build_pq_signed_intent_view, build_signed_intent_product,
};

use crate::acceptance::{
    DownstreamRefusalPosture, PaymentAcceptanceDeps, PaymentAcceptanceParams,
    PaymentAcceptancePayload, PaymentStageFinalityWiring, admit_payment_composition,
};
use crate::call::{PaymentCallDeps, PaymentCallParams, call_payment};
use crate::declaration::{
    CheckedPaymentAmount, ExpiryRefundTrigger, PAYMENT_LOCK_ID_BYTES, PaymentCallPayload,
    PaymentExecutionContext, PaymentFundingMode, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockId, PaymentLockIdConstructorParamsOverrides, PaymentMemberDeclaration,
    PaymentOperationKind, PaymentPlanParams, build_payment_lock_id,
};
use crate::error::PaymentDisposition;

use super::interface::{
    PaymentAccountAssetKey, PaymentPortContractCheck, PaymentPortContractRunnerDeps,
    PaymentPortContractViolation, PreparePaymentPortContractSubjectParams,
    PreparePaymentPortContractSubjectPayload, PreparedPaymentPortContractSubject,
};

pub(super) const BASELINE_MAX_INITIAL_UNIX_SECONDS: u64 = 1_700_000_000_u64;
pub(super) const GENEROUS_BUYER_BALANCE: u128 = 1_000_000_000_000_u128;

pub(super) struct ContractFixtureGen {
    seed: u64,
    counter: u64,
}

impl ContractFixtureGen {
    pub(super) const fn new(seed: u64) -> Self {
        Self { seed, counter: 1 }
    }

    pub(super) fn next_seq(&mut self) -> u64 {
        let cur = self.counter;
        self.counter = self.counter.saturating_add(1);
        cur
    }

    fn mix_bytes<const N: usize>(&mut self, salt: u8) -> [u8; N] {
        let seq = self.next_seq();
        let state = self
            .seed
            .wrapping_add(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let le = state.to_le_bytes();
        let mut out = [0_u8; N];
        for (idx, byte) in out.iter_mut().enumerate() {
            let lane = le[idx.checked_rem(8).unwrap_or(0)];
            let step = u8::try_from(idx.checked_rem(251).unwrap_or(0)).unwrap_or(1);
            *byte = lane.wrapping_add(salt).wrapping_add(step).max(1);
        }
        out
    }

    pub(super) fn next_lock_id(&mut self) -> PaymentLockId {
        build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
            bytes: Some(self.mix_bytes::<PAYMENT_LOCK_ID_BYTES>(0x41)),
        })
    }

    pub(super) fn next_context(
        &mut self,
        fencing_seq: u64,
        observed_at_unix_seconds: u64,
    ) -> PaymentExecutionContext {
        let issued_at = observed_at_unix_seconds
            .saturating_mul(1_000)
            .max(1_700_000_000_000);
        PaymentExecutionContext {
            idempotency_key: build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                    correlation_id: Some(self.mix_bytes::<CORRELATION_ID_BYTE_LENGTH>(0x51)),
                    stage_identity_digest: Some(
                        self.mix_bytes::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(0x61),
                    ),
                    issued_at_unix_millis: Some(issued_at),
                },
            ),
            fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(fencing_seq.max(1)),
            }),
            input_fingerprint: build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some(self.mix_bytes::<KEYED_DIGEST_BYTE_LENGTH>(0x71)),
                    })),
                },
            ),
            observed_at_unix_seconds,
        }
    }

    pub(super) fn build_signed_intent(
        &mut self,
        form: SignedIntentFormDescriptor,
        chain_id: u64,
        action_kind: IntentActionKind,
        nonce_override: Option<u64>,
        sig_fill: u8,
    ) -> SignedIntentProduct {
        let counter = nonce_override.unwrap_or_else(|| self.next_seq());
        let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
            counter: Some(counter),
            ..Default::default()
        });
        let view = match form {
            SignedIntentFormDescriptor::EvmEip712 => SignedIntentView::EvmEip712(
                build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
                    chain_id: Some(chain_id),
                    action_kind: Some(action_kind),
                    intent_nonce: Some(nonce),
                    signature_bytes: Some(vec![sig_fill.max(1); 65]),
                    ..Default::default()
                }),
            ),
            SignedIntentFormDescriptor::PqNativeMlDsa87 => SignedIntentView::PqNativeMlDsa87(
                build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                    chain_id: Some(chain_id),
                    action_kind: Some(action_kind),
                    intent_nonce: Some(nonce),
                    signature_bytes: Some(vec![sig_fill.max(1); 4_627]),
                    ..Default::default()
                }),
            ),
        };
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(view),
        })
    }
}

pub(super) fn prepare_subject(
    deps: &PaymentPortContractRunnerDeps,
    check: PaymentPortContractCheck,
    initial_unix_seconds: u64,
    default_unseeded_buyer_balance: u128,
) -> Result<PreparedPaymentPortContractSubject, PaymentPortContractViolation> {
    deps.subject_factory
        .prepare_port_contract_subject(
            PreparePaymentPortContractSubjectParams {
                initial_unix_seconds,
                default_unseeded_buyer_balance,
            },
            PreparePaymentPortContractSubjectPayload {},
        )
        .map_err(|err| PaymentPortContractViolation::SubjectPreparation {
            check,
            source: Box::new(err),
        })
}

pub(super) fn call_deps_for_subject(
    subject: &PreparedPaymentPortContractSubject,
) -> PaymentCallDeps {
    PaymentCallDeps {
        members: BTreeMap::from([(subject.declaration.member_id, subject.port.clone())]),
    }
}

pub(super) fn principal_for_form(form: PrincipalIdFormDescriptor, fill: u8) -> PrincipalId {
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

pub(super) fn entitlement_for_form(form: EntitlementIdFormDescriptor, fill: u8) -> EntitlementId {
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
    build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

pub(super) struct SubjectAnchorForms {
    pub(super) lock_form: PaymentInputFormDescriptor,
    pub(super) release_form: PaymentInputFormDescriptor,
    pub(super) deadline_refund_form: PaymentInputFormDescriptor,
    pub(super) freeze_refund_form: Option<PaymentInputFormDescriptor>,
    pub(super) chain_id: Caip2ChainId,
    pub(super) asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) asset: PaymentAssetId,
    pub(super) version: SettlementOutcomeRecordVersion,
}

pub(super) fn select_anchor_forms(
    subject: &PreparedPaymentPortContractSubject,
    check: PaymentPortContractCheck,
) -> Result<SubjectAnchorForms, PaymentPortContractViolation> {
    let decl = &subject.declaration;
    let Some((&asset_key, asset)) = decl.admitted_payment_assets.iter().next() else {
        return Err(PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: PaymentOperationKind::CreateLock,
        });
    };
    let Some(&version) = decl.supported_outcome_record_versions.iter().next() else {
        return Err(PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: PaymentOperationKind::CreateLock,
        });
    };
    for &lock_form in &decl.accepted_input_forms {
        if lock_form.operation_kind() != PaymentOperationKind::CreateLock {
            continue;
        }
        let ns = lock_form.chain_namespace();
        let Some(chain_id) = subject.chain_ids_by_namespace.get(&ns).cloned() else {
            continue;
        };
        let release_opt = decl.accepted_input_forms.iter().copied().find(|f| {
            f.operation_kind() == PaymentOperationKind::ReleaseOnDelivery
                && f.chain_namespace() == ns
        });
        let deadline_opt = decl.accepted_input_forms.iter().copied().find(|f| {
            matches!(
                f,
                PaymentInputFormDescriptor::ExpiryRefund {
                    chain_namespace,
                    refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
                    ..
                } if *chain_namespace == ns
            )
        });
        if let (Some(release_form), Some(deadline_refund_form)) = (release_opt, deadline_opt) {
            let freeze_refund_form = decl.accepted_input_forms.iter().copied().find(|f| {
                matches!(
                    f,
                    PaymentInputFormDescriptor::ExpiryRefund {
                        chain_namespace: Caip2ChainNamespace::Eip155,
                        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
                        ..
                    }
                )
            });
            return Ok(SubjectAnchorForms {
                lock_form,
                release_form,
                deadline_refund_form,
                freeze_refund_form,
                chain_id,
                asset_key,
                asset: asset.clone(),
                version,
            });
        }
    }
    Err(PaymentPortContractViolation::StateInvariantMismatch {
        check,
        operation_kind: PaymentOperationKind::CreateLock,
    })
}

pub(super) fn build_plan_for_form(
    decl: &PaymentMemberDeclaration,
    form: PaymentInputFormDescriptor,
    chain_id: Caip2ChainId,
    asset: PaymentAssetId,
    version: SettlementOutcomeRecordVersion,
) -> PaymentPlanParams {
    PaymentPlanParams {
        member_id: decl.member_id,
        operation_kind: form.operation_kind(),
        funding_mode: PaymentFundingMode::BuyerSelfFunded,
        chain_id,
        payment_asset_id: asset,
        minimum_settlement_tier: form.minimum_settlement_tier(),
        max_lock_expiry_window_seconds: decl.max_lock_expiry_window_seconds,
        call_deadline_millis: decl.max_call_deadline_millis,
        outcome_record_version: version,
    }
}

pub(super) fn admit_subject_form(
    subject: &PreparedPaymentPortContractSubject,
    plan_params: &PaymentPlanParams,
    input_form: PaymentInputFormDescriptor,
    amount: CheckedPaymentAmount,
    check: PaymentPortContractCheck,
) -> Result<(), PaymentPortContractViolation> {
    let wiring = match plan_params.operation_kind {
        PaymentOperationKind::CreateLock => PaymentStageFinalityWiring {
            finalizer_operation: Some(PaymentOperationKind::ReleaseOnDelivery),
            compensation_operation: Some(PaymentOperationKind::RefundOnExpiry),
            downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
        },
        PaymentOperationKind::ReleaseOnDelivery | PaymentOperationKind::RefundOnExpiry => {
            PaymentStageFinalityWiring {
                finalizer_operation: None,
                compensation_operation: None,
                downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
            }
        }
    };
    let _ = admit_payment_composition(
        &PaymentAcceptanceDeps {},
        PaymentAcceptanceParams {
            declaration: subject.declaration.clone(),
            plan_params: plan_params.clone(),
            min_payment_amount: subject.min_payment_amount,
            max_payment_amount: subject.max_payment_amount,
            finality_wiring: wiring,
        },
        PaymentAcceptancePayload {
            input_form,
            declared_amount: Some(amount),
        },
    )
    .map_err(|refusal| PaymentPortContractViolation::Composition {
        check,
        source: Box::new(refusal),
    })?;
    Ok(())
}

pub(super) async fn expect_fresh_value_refusal(
    deps: &PaymentCallDeps,
    call_params: PaymentCallParams,
    payload: PaymentCallPayload,
    check: PaymentPortContractCheck,
    expected_intent_form: SignedIntentFormDescriptor,
) -> Result<(), PaymentPortContractViolation> {
    let op = call_params.plan_params.operation_kind;
    match call_payment(deps, call_params, payload).await {
        Ok(_) => Err(PaymentPortContractViolation::ExpectedRefusalMissing {
            check,
            operation_kind: op,
        }),
        Err(err) => {
            if err.disposition() != PaymentDisposition::ValueRefusal {
                return Err(PaymentPortContractViolation::WrongRefusalDisposition {
                    check,
                    operation_kind: op,
                    expected_disposition: PaymentDisposition::ValueRefusal,
                    actual_disposition: err.disposition(),
                });
            }
            match err.into_unconsumed_inputs() {
                Some(inputs) if inputs.signed_intent_form() == expected_intent_form => Ok(()),
                Some(_) | None => Err(
                    PaymentPortContractViolation::MissingUnconsumedInputRecovery {
                        check,
                        operation_kind: op,
                    },
                ),
            }
        }
    }
}

pub(super) fn build_unbound_asset(decl: &PaymentMemberDeclaration) -> PaymentAssetId {
    let mut key = [0xEE_u8; BYTES64_IDENTIFIER_BYTES];
    let mut bump: u8 = 1;
    while decl.admitted_payment_assets.contains_key(&key) {
        key[0] = bump.max(1);
        key[1] = key[1].wrapping_add(1).max(1);
        bump = bump.wrapping_add(1).max(1);
    }
    match decl.member_id {
        PaymentIdentifier::Native => {
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
                view: Some(PaymentAssetIdView::Caip19Native(
                    build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                        asset_kind: Some(PaymentAssetKindIdentifier::Native),
                        asset_id: Some(key),
                        caip19_asset_type: Some("eip155:1/slip44:60".to_owned()),
                    }),
                )),
            })
        }
        PaymentIdentifier::ContractAsset => {
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
                view: Some(PaymentAssetIdView::Caip19ContractAsset(
                    build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                        asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                        asset_id: Some(key),
                        caip19_asset_type: Some(
                            "eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".to_owned(),
                        ),
                    }),
                )),
            })
        }
    }
}

pub(super) fn account_key(
    principal: PrincipalId,
    asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
) -> PaymentAccountAssetKey {
    PaymentAccountAssetKey {
        principal,
        asset_key,
    }
}
