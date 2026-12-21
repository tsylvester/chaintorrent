//! Reusable `test-support` `Overrides` and `build_*` builders for [`super`]'s settlement call requests, execution context, and call envelopes.

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, SettlementOutcomeRecordVersion,
    build_execution_stage_idempotency_key, build_fencing_token, build_input_fingerprint,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EvmBytes20PrincipalViewOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexViewOverrides, PaymentAssetId, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_deployment_id, build_entitlement_id,
    build_evm_bytes20_principal_view, build_interval_index, build_interval_index_view,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, IntentActionKind, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentProduct, SignedIntentView,
    build_evm_signed_intent_view, build_signed_intent_product,
};

use super::interface::{
    CheckedPaymentAmount, CreatePaymentLockRequest, ExpiryRefundTrigger, PaymentCallEnvelope,
    PaymentCallPayload, PaymentExecutionContext, PaymentFreshInput, PaymentFundingMode,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId, PaymentOperationKind,
    PaymentOutputFormDescriptor, PaymentResumeByKeyRequest, PublishedLockExpiryWindow,
    RefundPaymentOnExpiryRequest, ReleasePaymentOnDeliveryRequest,
};
use super::mock::{
    CheckedPaymentAmountConstructorParamsOverrides, DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS,
    DEFAULT_LOCK_EXPIRES_AT_UNIX_SECONDS, PaymentLockIdConstructorParamsOverrides,
    PublishedLockExpiryWindowConstructorParamsOverrides, build_checked_payment_amount,
    build_payment_lock_id, build_published_lock_expiry_window, default_eip155_input_forms,
    default_payment_asset_id_for_member,
};

pub(super) fn default_buyer_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

pub(super) fn default_seller_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

fn default_signed_intent_for_action(action_kind: IntentActionKind) -> SignedIntentProduct {
    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                action_kind: Some(action_kind),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    })
}

/// Optional field overrides for [`build_create_payment_lock_request`].
#[derive(Debug, Default)]
pub struct CreatePaymentLockRequestOverrides {
    pub input_form: Option<PaymentInputFormDescriptor>,
    pub lock_id: Option<PaymentLockId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub funding_mode: Option<PaymentFundingMode>,
    pub buyer_principal: Option<PrincipalId>,
    pub seller_principal: Option<PrincipalId>,
    pub entitlement_id: Option<EntitlementId>,
    pub deployment_id: Option<DeploymentId>,
    pub expiry_window: Option<PublishedLockExpiryWindow>,
    pub buyer_signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`CreatePaymentLockRequest`].
pub fn build_create_payment_lock_request(
    overrides: CreatePaymentLockRequestOverrides,
) -> CreatePaymentLockRequest {
    let [default_lock_form, _, _] = default_eip155_input_forms(PaymentIdentifier::Native);
    CreatePaymentLockRequest {
        input_form: overrides.input_form.unwrap_or(default_lock_form),
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or_else(|| default_payment_asset_id_for_member(PaymentIdentifier::Native)),
        amount: overrides.amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides::default())
        }),
        funding_mode: overrides
            .funding_mode
            .unwrap_or(PaymentFundingMode::BuyerSelfFunded),
        buyer_principal: overrides
            .buyer_principal
            .unwrap_or_else(default_buyer_principal),
        seller_principal: overrides
            .seller_principal
            .unwrap_or_else(default_seller_principal),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        expiry_window: overrides.expiry_window.unwrap_or_else(|| {
            build_published_lock_expiry_window(
                PublishedLockExpiryWindowConstructorParamsOverrides::default(),
            )
        }),
        buyer_signed_intent: overrides
            .buyer_signed_intent
            .unwrap_or_else(|| default_signed_intent_for_action(IntentActionKind::Lock)),
    }
}

/// Optional field overrides for [`build_release_payment_on_delivery_request`].
#[derive(Debug, Default)]
pub struct ReleasePaymentOnDeliveryRequestOverrides {
    pub input_form: Option<PaymentInputFormDescriptor>,
    pub lock_id: Option<PaymentLockId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub buyer_principal: Option<PrincipalId>,
    pub seller_principal: Option<PrincipalId>,
    pub entitlement_id: Option<EntitlementId>,
    pub old_interval: Option<IntervalIndex>,
    pub new_interval: Option<IntervalIndex>,
    pub delivery_statement: Option<DeliveryStatementProduct>,
    pub delivery_proof: Option<DeliveryProofProduct>,
    pub release_signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`ReleasePaymentOnDeliveryRequest`].
pub fn build_release_payment_on_delivery_request(
    overrides: ReleasePaymentOnDeliveryRequestOverrides,
) -> ReleasePaymentOnDeliveryRequest {
    let [_, default_release_form, _] = default_eip155_input_forms(PaymentIdentifier::Native);
    ReleasePaymentOnDeliveryRequest {
        input_form: overrides.input_form.unwrap_or(default_release_form),
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or_else(|| default_payment_asset_id_for_member(PaymentIdentifier::Native)),
        amount: overrides.amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides::default())
        }),
        buyer_principal: overrides
            .buyer_principal
            .unwrap_or_else(default_buyer_principal),
        seller_principal: overrides
            .seller_principal
            .unwrap_or_else(default_seller_principal),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        old_interval: overrides.old_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(0),
                })),
            })
        }),
        new_interval: overrides.new_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(1),
                })),
            })
        }),
        delivery_statement: overrides.delivery_statement.unwrap_or_else(|| {
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                ),
                view: None,
            })
        }),
        delivery_proof: overrides.delivery_proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
                view: None,
            })
        }),
        release_signed_intent: overrides
            .release_signed_intent
            .unwrap_or_else(|| default_signed_intent_for_action(IntentActionKind::Deliver)),
    }
}

/// Optional field overrides for [`build_refund_payment_on_expiry_request`].
#[derive(Debug, Default)]
pub struct RefundPaymentOnExpiryRequestOverrides {
    pub input_form: Option<PaymentInputFormDescriptor>,
    pub lock_id: Option<PaymentLockId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub buyer_principal: Option<PrincipalId>,
    pub seller_principal: Option<PrincipalId>,
    pub entitlement_id: Option<EntitlementId>,
    pub refund_trigger: Option<ExpiryRefundTrigger>,
    pub observed_at_unix_seconds: Option<u64>,
    pub refund_signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`RefundPaymentOnExpiryRequest`].
pub fn build_refund_payment_on_expiry_request(
    overrides: RefundPaymentOnExpiryRequestOverrides,
) -> RefundPaymentOnExpiryRequest {
    let [_, _, default_refund_form] = default_eip155_input_forms(PaymentIdentifier::Native);
    RefundPaymentOnExpiryRequest {
        input_form: overrides.input_form.unwrap_or(default_refund_form),
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or_else(|| default_payment_asset_id_for_member(PaymentIdentifier::Native)),
        amount: overrides.amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides::default())
        }),
        buyer_principal: overrides
            .buyer_principal
            .unwrap_or_else(default_buyer_principal),
        seller_principal: overrides
            .seller_principal
            .unwrap_or_else(default_seller_principal),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        refund_trigger: overrides
            .refund_trigger
            .unwrap_or(ExpiryRefundTrigger::DeadlineLapsed),
        observed_at_unix_seconds: overrides
            .observed_at_unix_seconds
            .unwrap_or(DEFAULT_LOCK_EXPIRES_AT_UNIX_SECONDS),
        refund_signed_intent: overrides.refund_signed_intent.unwrap_or_else(|| {
            default_signed_intent_for_action(IntentActionKind::WithdrawLapsedLock)
        }),
    }
}

/// Optional field overrides for [`build_payment_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentExecutionContextOverrides {
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    pub fencing_token: Option<FencingToken>,
    pub input_fingerprint: Option<InputFingerprint>,
    pub observed_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`PaymentExecutionContext`].
pub fn build_payment_execution_context(
    overrides: PaymentExecutionContextOverrides,
) -> PaymentExecutionContext {
    PaymentExecutionContext {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        observed_at_unix_seconds: overrides
            .observed_at_unix_seconds
            .unwrap_or(DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS),
    }
}

/// Optional field overrides for [`build_payment_resume_by_key_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentResumeByKeyRequestOverrides {
    pub operation_kind: Option<PaymentOperationKind>,
    pub lock_id: Option<PaymentLockId>,
    pub expected_output_form: Option<PaymentOutputFormDescriptor>,
}

/// Builds a valid [`PaymentResumeByKeyRequest`].
pub fn build_payment_resume_by_key_request(
    overrides: PaymentResumeByKeyRequestOverrides,
) -> PaymentResumeByKeyRequest {
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(PaymentOperationKind::CreateLock);
    let [lock_form, release_form, refund_form] =
        default_eip155_input_forms(PaymentIdentifier::Native);
    let default_output_form = match operation_kind {
        PaymentOperationKind::CreateLock => {
            lock_form.expected_output_form(SettlementOutcomeRecordVersion::V1)
        }
        PaymentOperationKind::ReleaseOnDelivery => {
            release_form.expected_output_form(SettlementOutcomeRecordVersion::V1)
        }
        PaymentOperationKind::RefundOnExpiry => {
            refund_form.expected_output_form(SettlementOutcomeRecordVersion::V1)
        }
    };
    PaymentResumeByKeyRequest {
        operation_kind,
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        expected_output_form: overrides
            .expected_output_form
            .unwrap_or(default_output_form),
    }
}

/// Optional field overrides for [`build_payment_call_payload`].
#[derive(Debug, Default)]
pub struct PaymentCallPayloadOverrides {
    pub context: Option<PaymentExecutionContext>,
    pub envelope: Option<PaymentCallEnvelope>,
}

/// Builds a valid move-only [`PaymentCallPayload`] (`Fresh(Lock(..))` by default).
pub fn build_payment_call_payload(overrides: PaymentCallPayloadOverrides) -> PaymentCallPayload {
    PaymentCallPayload {
        context: overrides.context.unwrap_or_else(|| {
            build_payment_execution_context(PaymentExecutionContextOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Lock(
                build_create_payment_lock_request(CreatePaymentLockRequestOverrides::default()),
            )))
        }),
    }
}
