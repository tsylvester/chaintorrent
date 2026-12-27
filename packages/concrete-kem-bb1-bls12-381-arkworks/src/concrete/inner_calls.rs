//! Deterministic child-key derivation, inner `entropy-port`, `hashing-port`, and `kdf-port` invocation helpers, and identity-binding receipt decoders for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use entropy_port::call::{EntropyCallDeps, EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInput,
    EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingSecretXofOutputParams, HashingCustomizationMode,
    HashingDigestOutput, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingIdentifier, HashingInput, HashingOperationKind,
    HashingOutput, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputView, HashingSecretXofOutputForm,
    HashingSecurityTier, HashingStagePlanParams,
};
use kdf_port::call::{KdfCallDeps, KdfCallParams, call_kdf};
use kdf_port::declaration::{
    KDF_OUTPUT_512_BYTES, KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams, MIN_KDF_KEY_BYTES,
};
use kdf_port::port::{
    KdfContextInput, KdfInput, KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayload,
};
use kem_port::declaration::{KemInputSlot, KemOperation};
use kem_port::port::KemIdentityBinding;
use pairing_protocol_capability::bb1_kem::Bb1IdentityTarget;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementIdFormDescriptor, EntitlementIdReceiptParams,
    EntitlementIdView,
};

use crate::declaration::BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES;
use crate::error::{
    Bb1Bls12_381ArkworksCodecFailure, Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause,
    Bb1Bls12_381ArkworksErrorParams,
};

const SHORT_PUBLISHER_SEED_EXPAND_DOMAIN_TAG: &[u8] =
    b"chaintorrent.bb1-bls12-381-arkworks.short-seed-expand.v1";

pub(super) type InternalConcreteReturn<T> = Result<T, Box<Bb1Bls12_381ArkworksError>>;

pub(super) enum DecodedIdentityComponents {
    Asset {
        deployment_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    Entitlement {
        deployment_id: [u8; BYTES64_IDENTIFIER_BYTES],
        entitlement_id: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    },
}

impl DecodedIdentityComponents {
    pub(super) fn as_bb1_target(&self) -> Bb1IdentityTarget<'_> {
        match self {
            Self::Asset { deployment_id } => Bb1IdentityTarget::Asset {
                asset_id_bytes: deployment_id,
            },
            Self::Entitlement {
                deployment_id,
                entitlement_id,
            } => Bb1IdentityTarget::Entitlement {
                asset_id_bytes: deployment_id,
                entitlement_id_bytes: entitlement_id,
            },
        }
    }
}

pub(super) fn derive_inner_key(
    parent_key: StageIdempotencyKey,
    label: &[u8],
    operation: KemOperation,
) -> InternalConcreteReturn<StageIdempotencyKey> {
    parent_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: label,
            issued_at_unix_millis: parent_key.issued_at_unix_millis(),
        })
        .map_err(|_| {
            Box::new(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation,
                    cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                        slot: KemInputSlot::ParameterSet,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                },
            ))
        })
}

pub(super) async fn draw_wide_entropy(
    entropy_call_deps: &EntropyCallDeps,
    child_key: StageIdempotencyKey,
    operation: KemOperation,
) -> InternalConcreteReturn<SecretWrapper> {
    let draw_bytes = BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES;
    let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: draw_bytes,
        },
        view: EntropyRequestView {
            draw_byte_length: draw_bytes,
        },
    })
    .map_err(|_| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                    slot: KemInputSlot::ParameterSet,
                    reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
                },
            },
        ))
    })?;
    let output = call_entropy(
        entropy_call_deps,
        EntropyCallParams {
            identifier: EntropyIdentifier::Os,
            plan_params: EntropyPlanParams {
                draw_byte_length: draw_bytes,
            },
        },
        entropy_port::port::EntropyPortPayload {
            idempotency_key: child_key,
            envelope: entropy_port::port::EntropyInvocationEnvelope::Fresh(EntropyInput {
                request,
            }),
        },
    )
    .await
    .map_err(|source| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::Entropy {
                    member: EntropyIdentifier::Os,
                    requested_bytes: draw_bytes,
                    source,
                },
            },
        ))
    })?;
    let decoded = output
        .random_bytes
        .decode_receipt(EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: draw_bytes,
        })
        .map_err(|_| {
            Box::new(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation,
                    cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                        slot: KemInputSlot::ParameterSet,
                        reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
                    },
                },
            ))
        })?;
    Ok(decoded.random_bytes)
}

pub(super) fn normalize_publisher_seed(
    hashing_call_deps: &HashingCallDeps,
    parent_key: StageIdempotencyKey,
    operation: KemOperation,
    seed: SecretWrapper,
) -> InternalConcreteReturn<SecretWrapper> {
    if seed.form_descriptor().declared_byte_length() >= MIN_KDF_KEY_BYTES {
        return Ok(seed);
    }
    let child_key = derive_inner_key(
        parent_key,
        b"bb1_bls12_381_arkworks.short_seed_expand",
        operation,
    )?;
    let secret_form = seed.form_descriptor();
    let secret_input =
        HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
            form: HashingSecretInputForm { secret_form },
            view: HashingSecretInputView { secret_bytes: seed },
        })
        .map_err(|_| {
            Box::new(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation,
                    cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                        slot: KemInputSlot::ParameterSet,
                        reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
                    },
                },
            ))
        })?;
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: SHORT_PUBLISHER_SEED_EXPAND_DOMAIN_TAG.to_vec(),
    })
    .map_err(|_| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                    slot: KemInputSlot::ParameterSet,
                    reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                },
            },
        ))
    })?;
    let output_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
    };
    let output = call_hashing(
        hashing_call_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: Some(output_secret_form),
            },
        },
        hashing_port::port::HashingPortPayload {
            idempotency_key: child_key,
            envelope: hashing_port::port::HashingInvocationEnvelope::Fresh(
                HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SecretMaterial(secret_input),
                },
            ),
        },
    )
    .map_err(|source| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::Hashing {
                    member: HashingIdentifier::CtMerkle,
                    hashing_operation: HashingOperationKind::DigestBytes64,
                    source,
                },
            },
        ))
    })?;
    let secret_digest = match output {
        HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::SecretDigest(product),
        } => product,
        HashingOutput::CommitMerkle { .. }
        | HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::PublicDigest(_),
        }
        | HashingOutput::ExpandXof { .. } => {
            return Err(Box::new(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation,
                    cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                        slot: KemInputSlot::ParameterSet,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                },
            )));
        }
    };
    let decoded = secret_digest
        .decode_receipt(DecodeHashingSecretXofOutputParams {
            accepted_form: HashingSecretXofOutputForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
                output_secret_form,
            },
        })
        .map_err(|_| {
            Box::new(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation,
                    cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                        slot: KemInputSlot::ParameterSet,
                        reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
                    },
                },
            ))
        })?;
    Ok(decoded.view.output_secret)
}

pub(super) fn derive_kdf_wide_coin(
    kdf_call_deps: &KdfCallDeps,
    child_key: StageIdempotencyKey,
    operation: KemOperation,
    domain_profile: KdfDomainProfile,
    seed: SecretWrapper,
    derivation_context: KdfContextInput,
) -> InternalConcreteReturn<SecretWrapper> {
    let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits512,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        },
    })
    .map_err(|_| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                    slot: KemInputSlot::ParameterSet,
                    reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                },
            },
        ))
    })?;
    let output = call_kdf(
        kdf_call_deps,
        KdfCallParams {
            identifier: KdfIdentifier::Kmac256,
            plan_params,
        },
        KdfPayload {
            stage_key: child_key,
            envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                primary_key: KdfKeyInput::MultiUseSecret(seed),
                secondary_key: None,
                derivation_context,
            })),
        },
    )
    .map_err(|source| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::Kdf {
                    member: KdfIdentifier::Kmac256,
                    operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                    domain_profile,
                    source,
                },
            },
        ))
    })?;
    match output {
        KdfOutput::MultiUseSecret(secret) => Ok(secret),
        KdfOutput::SingleUseSecret(_)
        | KdfOutput::MultiUsePieceGroupKey(_)
        | KdfOutput::SingleUsePieceGroupKey(_)
        | KdfOutput::MultiUseEncapsulatedKey(_)
        | KdfOutput::SingleUseEncapsulatedKey(_) => Err(Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                    slot: KemInputSlot::ParameterSet,
                    reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                },
            },
        ))),
    }
}

pub(super) fn decode_identity_binding_components(
    operation: KemOperation,
    binding: &KemIdentityBinding,
) -> InternalConcreteReturn<DecodedIdentityComponents> {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => {
            let dep_view = asset
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(|_| {
                    Box::new(Bb1Bls12_381ArkworksError::new(
                        Bb1Bls12_381ArkworksErrorParams {
                            operation,
                            cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                                slot: KemInputSlot::IdentityBinding,
                                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                            },
                        },
                    ))
                })?;
            Ok(DecodedIdentityComponents::Asset {
                deployment_id: dep_view.bytes,
            })
        }
        KemIdentityBinding::EntitlementToken(entitlement) => {
            let dep_view = entitlement
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(|_| {
                    Box::new(Bb1Bls12_381ArkworksError::new(
                        Bb1Bls12_381ArkworksErrorParams {
                            operation,
                            cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                                slot: KemInputSlot::IdentityBinding,
                                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                            },
                        },
                    ))
                })?;
            let ent_view = entitlement
                .entitlement_id
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: EntitlementIdFormDescriptor::EvmUint256,
                })
                .map_err(|_| {
                    Box::new(Bb1Bls12_381ArkworksError::new(
                        Bb1Bls12_381ArkworksErrorParams {
                            operation,
                            cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                                slot: KemInputSlot::IdentityBinding,
                                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                            },
                        },
                    ))
                })?;
            match ent_view {
                EntitlementIdView::EvmUint256(evm_view) => {
                    Ok(DecodedIdentityComponents::Entitlement {
                        deployment_id: dep_view.bytes,
                        entitlement_id: evm_view.bytes,
                    })
                }
                EntitlementIdView::ProtocolBytes64(_) => Err(Box::new(
                    Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                        operation,
                        cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                            slot: KemInputSlot::IdentityBinding,
                            reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
                        },
                    }),
                )),
            }
        }
    }
}
