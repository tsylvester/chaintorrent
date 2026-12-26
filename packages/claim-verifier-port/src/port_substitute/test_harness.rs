//! Test-only future polling, `ChainPq` fixture builders, and scripted [`IClaimVerifierPort`] helpers for [`super`].

use std::collections::BTreeSet;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimProofClassIdentifier, ClaimVoucherConstructorParams, ClaimVoucherFormDescriptor,
    ClaimVoucherProduct, ClaimVoucherReceiptParams, ClaimVoucherView, build_caip2_chain_id,
};
use protocol_products::key_commitment::{ML_DSA_87_PUBLIC_KEY_BYTES, SignatureSchemeId};

use crate::declaration::{
    CalldataVerifierPublicKeyConstructorParamsOverrides, ClaimVerifierCallContext,
    ClaimVerifierCallContextConstructorParamsOverrides, ClaimVerifierOperationKind,
    ClaimVerifierPayload, ClaimVerifierPayloadBody, ClaimVerifierPlanParams,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherRequestInputConstructorParamsOverrides, VerifierKeyFormDescriptor,
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeyStatus,
    VoucherRequestInputFormOverrides, build_calldata_verifier_public_key,
    build_claim_verifier_call_context, build_claim_verifier_plan_params,
    build_claim_voucher_request_input, build_verifier_key_record, build_voucher_request_input_form,
};
use crate::error::ClaimVerifierUnconsumedInput;
use crate::port::{
    ClaimVerifierCallFuture, ClaimVerifierPortParams, ClaimVerifierPortReturn, IClaimVerifierPort,
};

use super::interface::{SUBSTITUTE_SIGNING_SECRET_BYTES, SubstituteRegisteredKey};
use super::mock::{SubstituteRegisteredKeyOverrides, build_substitute_registered_key};

pub(super) const TEST_TIMESTAMP: u64 = 1_700_000_500;
pub(super) const PQ_CHAIN_ID_NUM: u64 = 9_001;
pub(super) const PQ_REGISTRY_BYTE: u8 = 0x51;
pub(super) const PQ_CLAIMANT_BYTE: u8 = 0x52;
pub(super) const PQ_CHAIN_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x61_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const PQ_CHAIN_KEY_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x62_u8; BYTES64_IDENTIFIER_BYTES];

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("ready test future unexpectedly returned Poll::Pending"),
    }
}

pub(super) fn extract_unconsumed(payload: ClaimVerifierPayload) -> ClaimVerifierUnconsumedInput {
    match payload.body {
        ClaimVerifierPayloadBody::VoucherRequest(req) => {
            ClaimVerifierUnconsumedInput::VoucherRequest(Some(req.into_parts().raw_proof_material))
        }
        ClaimVerifierPayloadBody::KeyQuery(_) => ClaimVerifierUnconsumedInput::KeyQuery,
        ClaimVerifierPayloadBody::VoucherVerification(verify) => {
            ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                verify.into_parts().voucher,
            )))
        }
    }
}

pub(super) fn test_call_context(timestamp: u64) -> ClaimVerifierCallContext {
    build_claim_verifier_call_context(ClaimVerifierCallContextConstructorParamsOverrides {
        idempotency_key: None,
        call_timestamp_unix_seconds: Some(timestamp),
    })
}

pub(super) fn build_proof_material(secret_bytes: Vec<u8>) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_bytes.len(),
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(secret_bytes),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn chain_pq_id() -> Caip2ChainId {
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(PQ_CHAIN_ID_NUM),
    })
}

pub(super) fn chain_pq_registry() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [PQ_REGISTRY_BYTE; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    })
}

pub(super) fn chain_pq_claimant() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [PQ_CLAIMANT_BYTE; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    })
}

pub(super) fn chain_pq_registered_key() -> SubstituteRegisteredKey {
    build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        chain_id: Some(chain_pq_id()),
        registry_contract: Some(chain_pq_registry()),
        record: Some(build_verifier_key_record(
            VerifierKeyRecordConstructorParamsOverrides {
                verifier_key_id: Some(PQ_CHAIN_KEY_ID),
                key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                key_commitment: Some(PQ_CHAIN_KEY_COMMITMENT),
                status: Some(VerifierKeyStatus::Active),
                validity_window: None,
            },
        )),
        calldata_public_key: Some(build_calldata_verifier_public_key(
            CalldataVerifierPublicKeyConstructorParamsOverrides {
                verifier_key_id: Some(PQ_CHAIN_KEY_ID),
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                public_key_bytes: Some(vec![0x7C_u8; ML_DSA_87_PUBLIC_KEY_BYTES]),
            },
        )),
        signing_secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: SUBSTITUTE_SIGNING_SECRET_BYTES,
                }),
                secret_bytes: Some(vec![0xB7_u8; SUBSTITUTE_SIGNING_SECRET_BYTES]),
            },
        )),
    })
}

pub(super) fn chain_pq_request_plan_and_payload() -> (ClaimVerifierPlanParams, ClaimVerifierPayload)
{
    let plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::RequestVoucher),
            caip2_chain_id: Some(chain_pq_id()),
            admitted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
            ])),
            ..Default::default()
        });
    let req =
        build_claim_voucher_request_input(ClaimVoucherRequestInputConstructorParamsOverrides {
            input_form: Some(build_voucher_request_input_form(
                VoucherRequestInputFormOverrides {
                    voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    proof_class: Some(ClaimProofClassIdentifier::Provenance),
                    ..Default::default()
                },
            )),
            chain_id: Some(chain_pq_id()),
            registry_contract: Some(chain_pq_registry()),
            claimant_identity: Some(chain_pq_claimant()),
            ..Default::default()
        });
    (
        plan,
        ClaimVerifierPayload {
            context: test_call_context(TEST_TIMESTAMP),
            body: ClaimVerifierPayloadBody::VoucherRequest(req),
        },
    )
}

pub(super) fn clone_voucher_with_mutation(
    voucher: &ClaimVoucherProduct,
    mutate: impl FnOnce(&mut ClaimVoucherView),
) -> Result<ClaimVoucherProduct, Box<dyn std::error::Error>> {
    let form = voucher.form_descriptor();
    let mut view = voucher.decode_receipt(ClaimVoucherReceiptParams {
        accepted_form: form,
    })?;
    mutate(&mut view);
    Ok(ClaimVoucherProduct::try_new(
        ClaimVoucherConstructorParams {
            form_descriptor: form,
            view,
        },
    )?)
}

pub(super) struct ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    handler: F,
}

impl<F> ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    pub(super) fn shared(handler: F) -> Arc<dyn IClaimVerifierPort> {
        Arc::new(Self { handler })
    }
}

impl<F> IClaimVerifierPort for ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        let out = (self.handler)(params, payload);
        Box::pin(ready(out))
    }
}
