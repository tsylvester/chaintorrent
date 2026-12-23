//! Secret-free `KeyedDigest` computation for single-use custody commit confirmations in [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};
use idempotency_store_port::declaration::{SingleUseCustodySlot, SingleUseCustodyValue};
use protocol_products::credential_forms::CredentialSecretKeyedDigestParams;
use protocol_products::deployment_identity::ProductKeyedDigestParams;
use protocol_products::intent_and_voucher_forms::IntentVoucherKeyedDigestParams;

use crate::error::RedbStorageFailureKind;

use super::codec_views::encode_stage_key_bytes;

const CUSTODY_DIGEST_KEY: [u8; 32] = [0x6A_u8; 32];
const CUSTODY_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.adapter-redb.custody-slot.v1";

pub(super) fn compute_slot_keyed_digest(
    slot: &SingleUseCustodySlot,
    stage_key: StageIdempotencyKey,
) -> Result<KeyedDigest, RedbStorageFailureKind> {
    let mut ctx = Vec::with_capacity(107);
    ctx.extend_from_slice(&encode_stage_key_bytes(stage_key));
    ctx.extend_from_slice(&slot.slot_index().to_be_bytes());
    match slot.borrow_value() {
        SingleUseCustodyValue::RawWrapper(wrapper) => wrapper
            .keyed_digest(KeyedDigestParams {
                digest_key: &CUSTODY_DIGEST_KEY,
                customization: CUSTODY_DIGEST_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
        SingleUseCustodyValue::DeploymentAllocation(prod) => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: CUSTODY_DIGEST_KEY.len(),
                },
                secret_bytes: CUSTODY_DIGEST_KEY.to_vec(),
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant)?;
            prod.keyed_digest(ProductKeyedDigestParams {
                secret: &secret,
                digest_key: &CUSTODY_DIGEST_KEY,
                context: &ctx,
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant)
        }
        SingleUseCustodyValue::IssuanceSecret(prod) => prod
            .keyed_digest(CredentialSecretKeyedDigestParams {
                digest_key: &CUSTODY_DIGEST_KEY,
                context: &ctx,
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
        SingleUseCustodyValue::SignedIntent(prod) => prod
            .keyed_digest(IntentVoucherKeyedDigestParams {
                digest_key: &CUSTODY_DIGEST_KEY,
                context: &ctx,
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
        SingleUseCustodyValue::ClaimVoucher(prod) => prod
            .keyed_digest(IntentVoucherKeyedDigestParams {
                digest_key: &CUSTODY_DIGEST_KEY,
                context: &ctx,
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
    }
}
