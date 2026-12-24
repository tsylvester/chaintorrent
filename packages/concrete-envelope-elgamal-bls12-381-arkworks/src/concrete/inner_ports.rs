//! Private inner `hashing-port` (`ExpandXof` / `DigestBytes64`) and inner `entropy-port` (`Os`, `64`-byte PoP nonces) call helpers preserving child `StageIdempotencyKey` derivation and inner errors unchanged for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use entropy_port::call::{EntropyCallDeps, EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInput,
    EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingBytes64DigestParams, DecodeHashingSecretXofOutputParams, HashingByteInputForm,
    HashingByteInputProduct, HashingByteInputProductConstructorParams, HashingByteInputRole,
    HashingByteInputView, HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams,
    HashingIdentifier, HashingInput, HashingOutput, HashingSecretInputForm,
    HashingSecretInputProduct, HashingSecretInputProductConstructorParams, HashingSecretInputView,
    HashingSecretXofOutputForm, HashingSecurityTier, HashingStagePlanParams,
    HashingXofOutputEnvelope, HashingXofOutputTarget,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::credential_forms::{BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::error::{ElgamalBls12_381ArkworksErrorCause, ElgamalBls12_381RefusalDetail};

use super::interface::{
    ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_CHILD_LABEL,
    ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG, ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES,
    ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES, InnerChildKeyReturn, InnerDigest64Return,
    InnerSecretReturn,
};

const SUITE_ID_PREFIX_BYTES_U32: u32 = 64;
const PUBLIC_KEY_PREIMAGE_BYTES_U32: u32 = 448;

const _: () = assert!(BYTES64_IDENTIFIER_BYTES == 64);
const _: () = assert!(ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES == 448);

fn derive_inner_child_key(
    parent_key: StageIdempotencyKey,
    child_label: &[u8],
    fallback_detail: ElgamalBls12_381RefusalDetail,
) -> InnerChildKeyReturn {
    parent_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: child_label,
            issued_at_unix_millis: parent_key.issued_at_unix_millis(),
        })
        .map_err(|_| ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(fallback_detail))
}

pub(super) fn expand_keygen_scalar_seed(
    hashing_deps: &HashingCallDeps,
    parent_key: StageIdempotencyKey,
    domain_tag_bytes: &[u8],
    child_label: &[u8],
    suite_id_bytes: &[u8; BYTES64_IDENTIFIER_BYTES],
    key_generation_seed: &SecretWrapper,
) -> InnerSecretReturn {
    let child_key = derive_inner_child_key(
        parent_key,
        child_label,
        ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
    )?;
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: domain_tag_bytes.to_vec(),
    })
    .map_err(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration)?;
    let prefix_product =
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: HashingByteInputRole::DomainMessage,
                max_payload_bytes: SUITE_ID_PREFIX_BYTES_U32,
            },
            view: HashingByteInputView {
                input_role: HashingByteInputRole::DomainMessage,
                payload_bytes: suite_id_bytes.to_vec(),
            },
        })
        .map_err(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration)?;
    let secret_product =
        HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
            form: HashingSecretInputForm {
                secret_form: key_generation_seed.form_descriptor(),
            },
            view: HashingSecretInputView {
                secret_bytes: key_generation_seed.clone(),
            },
        })
        .map_err(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration)?;
    let output_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES,
    };
    let output = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::ExpandXof {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                output_target: HashingXofOutputTarget::SecretMaterial { output_secret_form },
            },
        },
        HashingPortPayload {
            idempotency_key: child_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                public_prefix: Some(prefix_product),
                source: HashingDigestSourceInput::SecretMaterial(secret_product),
            }),
        },
    )
    .map_err(ElgamalBls12_381ArkworksErrorCause::Hashing)?;
    let HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::SecretStream(secret_xof),
    } = output
    else {
        return Err(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
            ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
        ));
    };
    let decoded = secret_xof
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: HashingSecretXofOutputForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
                output_secret_form,
            },
        })
        .map_err(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration)?;
    Ok(decoded.view.output_secret)
}

pub(super) fn compute_public_key_digest(
    hashing_deps: &HashingCallDeps,
    parent_key: StageIdempotencyKey,
    suite_id_bytes: &[u8; BYTES64_IDENTIFIER_BYTES],
    pk1_g1: &[u8; BLS12_381_EIP2537_G1_BYTES],
    pk2_g2: &[u8; BLS12_381_EIP2537_G2_BYTES],
) -> InnerDigest64Return {
    let child_key = derive_inner_child_key(
        parent_key,
        ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_CHILD_LABEL,
        ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
    )?;
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG.to_vec(),
    })
    .map_err(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration)?;
    let mut preimage = Vec::with_capacity(ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES);
    preimage.extend_from_slice(suite_id_bytes);
    preimage.extend_from_slice(pk1_g1);
    preimage.extend_from_slice(pk2_g2);
    let input_product =
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: HashingByteInputRole::DomainMessage,
                max_payload_bytes: PUBLIC_KEY_PREIMAGE_BYTES_U32,
            },
            view: HashingByteInputView {
                input_role: HashingByteInputRole::DomainMessage,
                payload_bytes: preimage,
            },
        })
        .map_err(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration)?;
    let output = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        HashingPortPayload {
            idempotency_key: child_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(input_product),
            }),
        },
    )
    .map_err(ElgamalBls12_381ArkworksErrorCause::Hashing)?;
    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(digest_product),
    } = output
    else {
        return Err(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
            ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
        ));
    };
    let decoded = digest_product
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: HashingBytes64DigestForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
        })
        .map_err(ElgamalBls12_381ArkworksErrorCause::HashingDeclaration)?;
    Ok(decoded.view.digest_bytes)
}

pub(super) async fn draw_pop_nonce_seed(
    entropy_deps: &EntropyCallDeps,
    parent_key: StageIdempotencyKey,
    child_label: &[u8],
) -> InnerSecretReturn {
    let child_key = derive_inner_child_key(
        parent_key,
        child_label,
        ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
    )?;
    let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES,
        },
        view: EntropyRequestView {
            draw_byte_length: ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES,
        },
    })
    .map_err(ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration)?;
    let output = call_entropy(
        entropy_deps,
        EntropyCallParams {
            identifier: EntropyIdentifier::Os,
            plan_params: EntropyPlanParams {
                draw_byte_length: ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES,
            },
        },
        EntropyPortPayload {
            idempotency_key: child_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
        },
    )
    .await
    .map_err(ElgamalBls12_381ArkworksErrorCause::Entropy)?;
    let decoded = output
        .random_bytes
        .decode_receipt(EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES,
        })
        .map_err(ElgamalBls12_381ArkworksErrorCause::EntropyDeclaration)?;
    Ok(decoded.random_bytes)
}
