//! Parameter-set digest computation helper backing `IKemPort::setup` for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingBytes64DigestParams, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
    HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams,
    HashingIdentifier, HashingInput, HashingOperationKind, HashingOutput, HashingSecurityTier,
    HashingStagePlanParams,
};
use kem_port::declaration::{KemOperation, KemOutputSlot};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestView,
};

use crate::error::{
    Bb1Bls12_381ArkworksCodecFailure, Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause,
    Bb1Bls12_381ArkworksErrorParams,
};

use super::inner_calls::InternalConcreteReturn;

const PARAMETER_SET_DIGEST_DOMAIN_TAG: &[u8] =
    b"chaintorrent.bb1-bls12-381-arkworks.parameter-set-digest.v1";

pub(super) struct ParameterSetDigestInput<'a> {
    pub(super) credential_form: CredentialForm,
    pub(super) identity_scope: IdentityScope,
    pub(super) g1: &'a [u8; BLS12_381_EIP2537_G1_BYTES],
    pub(super) u0: &'a [u8; BLS12_381_EIP2537_G1_BYTES],
    pub(super) u1: &'a [u8; BLS12_381_EIP2537_G1_BYTES],
    pub(super) g2: &'a [u8; BLS12_381_EIP2537_G2_BYTES],
    pub(super) hpub: &'a [u8; BLS12_381_EIP2537_G2_BYTES],
}

pub(super) fn compute_parameter_set_digest(
    hashing_call_deps: &HashingCallDeps,
    child_key: StageIdempotencyKey,
    input: ParameterSetDigestInput<'_>,
) -> InternalConcreteReturn<ParameterSetDigest> {
    let mut framed = Vec::with_capacity(
        2_usize.saturating_add(
            BLS12_381_EIP2537_G1_BYTES
                .saturating_mul(3)
                .saturating_add(BLS12_381_EIP2537_G2_BYTES.saturating_mul(2)),
        ),
    );
    framed.push(input.credential_form.wire_code());
    framed.push(input.identity_scope.wire_code());
    framed.extend_from_slice(input.g1);
    framed.extend_from_slice(input.u0);
    framed.extend_from_slice(input.u1);
    framed.extend_from_slice(input.g2);
    framed.extend_from_slice(input.hpub);

    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes: 1_024,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::DomainMessage,
            payload_bytes: framed,
        },
    })
    .map_err(|_| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation: KemOperation::Setup,
                cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                    slot: KemOutputSlot::ParameterSetDigest,
                    reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                },
            },
        ))
    })?;
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: PARAMETER_SET_DIGEST_DOMAIN_TAG.to_vec(),
    })
    .map_err(|_| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation: KemOperation::Setup,
                cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                    slot: KemOutputSlot::ParameterSetDigest,
                    reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                },
            },
        ))
    })?;
    let output = call_hashing(
        hashing_call_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        hashing_port::port::HashingPortPayload {
            idempotency_key: child_key,
            envelope: hashing_port::port::HashingInvocationEnvelope::Fresh(
                HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(byte_input),
                },
            ),
        },
    )
    .map_err(|source| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation: KemOperation::Setup,
                cause: Bb1Bls12_381ArkworksErrorCause::Hashing {
                    member: HashingIdentifier::CtMerkle,
                    hashing_operation: HashingOperationKind::DigestBytes64,
                    source,
                },
            },
        ))
    })?;
    let digest_product = match output {
        HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::PublicDigest(product),
        } => product,
        HashingOutput::CommitMerkle { .. }
        | HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::SecretDigest(_),
        }
        | HashingOutput::ExpandXof { .. } => {
            return Err(Box::new(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Setup,
                    cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                        slot: KemOutputSlot::ParameterSetDigest,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                },
            )));
        }
    };
    let digest_view = digest_product
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: HashingBytes64DigestForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
        })
        .map_err(|_| {
            Box::new(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Setup,
                    cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                        slot: KemOutputSlot::ParameterSetDigest,
                        reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
                    },
                },
            ))
        })?;
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: digest_view.view.digest_bytes,
        },
    })
    .map_err(|_| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation: KemOperation::Setup,
                cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                    slot: KemOutputSlot::ParameterSetDigest,
                    reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                },
            },
        ))
    })
}
