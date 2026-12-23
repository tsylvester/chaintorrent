//! Deterministic binary framing for `ServiceDeduplicationIdentity` and `SignedIntentView` in [`super`].

use idempotency_store_port::declaration::{
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdReceiptParams,
    EntitlementIdView, EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexReceiptParams,
    IntervalIndexView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdReceiptParams, PrincipalIdView, ProtocolBytes64EntitlementView,
    ProtocolBytes64PrincipalView, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, EIP712_HASH_BYTES,
    EvmSignedIntentView, IntentActionKind, IntentNonce, IntentNonceConstructorParams,
    PqSignedIntentView, SignedIntentView, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use crate::error::RedbStorageFailureKind;

use super::codec_views::{ByteCursor, push_len_prefixed};
use super::interface::AdapterBytesReturn;

fn encode_principal_id(
    buf: &mut Vec<u8>,
    principal: &PrincipalId,
) -> Result<(), RedbStorageFailureKind> {
    let form = principal.form_descriptor();
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form,
        })
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    buf.push(form.wire_code());
    match view {
        PrincipalIdView::EvmBytes20(v) => buf.extend_from_slice(&v.bytes),
        PrincipalIdView::ProtocolBytes64(v) => buf.extend_from_slice(&v.bytes),
    }
    Ok(())
}

fn decode_principal_id(cursor: &mut ByteCursor<'_>) -> Result<PrincipalId, RedbStorageFailureKind> {
    let form = PrincipalIdFormDescriptor::try_from_wire_code(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?,
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

pub(super) fn encode_optional_deduplication(
    buf: &mut Vec<u8>,
    dedup: Option<&ServiceDeduplicationIdentity>,
) -> Result<(), RedbStorageFailureKind> {
    let Some(identity) = dedup else {
        buf.push(0_u8);
        return Ok(());
    };
    match identity {
        ServiceDeduplicationIdentity::ChainIntent {
            chain_id,
            action_kind,
            acting_principal,
            intent_nonce,
        } => {
            buf.push(1_u8);
            buf.push(chain_id.namespace().wire_code());
            buf.extend_from_slice(&chain_id.chain_id().to_be_bytes());
            buf.push(action_kind.wire_code());
            encode_principal_id(buf, acting_principal)?;
            buf.push(intent_nonce.replay_mode().wire_code());
            buf.extend_from_slice(&intent_nonce.counter().to_be_bytes());
        }
        ServiceDeduplicationIdentity::ClaimVoucher {
            chain_id,
            verifier_key_id,
            voucher_nonce,
        } => {
            buf.push(2_u8);
            buf.push(chain_id.namespace().wire_code());
            buf.extend_from_slice(&chain_id.chain_id().to_be_bytes());
            buf.extend_from_slice(verifier_key_id);
            buf.push(voucher_nonce.replay_mode().wire_code());
            buf.extend_from_slice(&voucher_nonce.nonce().to_be_bytes());
        }
        ServiceDeduplicationIdentity::KeyRotation {
            acting_principal,
            pq_commitment_form,
            signer_scheme,
            replay_mode,
            rotation_counter,
        } => {
            buf.push(3_u8);
            encode_principal_id(buf, acting_principal)?;
            buf.push(pq_commitment_form.wire_code());
            buf.extend_from_slice(&signer_scheme.wire_code().to_be_bytes());
            buf.push(replay_mode.wire_code());
            buf.extend_from_slice(&rotation_counter.to_be_bytes());
        }
        ServiceDeduplicationIdentity::RegistryDeployment {
            deployment_id,
            entitlement_id,
            interval_index,
            minimum_tier,
        } => {
            buf.push(4_u8);
            let dep_view = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deployment_id.form_descriptor(),
                })
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            buf.extend_from_slice(&dep_view.bytes);
            match entitlement_id {
                None => buf.push(0_u8),
                Some(ent) => {
                    buf.push(1_u8);
                    let ent_form = ent.form_descriptor();
                    buf.push(ent_form.wire_code());
                    let ev = ent
                        .decode_receipt(EntitlementIdReceiptParams {
                            accepted_form: ent_form,
                        })
                        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
                    match ev {
                        EntitlementIdView::EvmUint256(v) => buf.extend_from_slice(&v.bytes),
                        EntitlementIdView::ProtocolBytes64(v) => buf.extend_from_slice(&v.bytes),
                    }
                }
            }
            match interval_index {
                None => buf.push(0_u8),
                Some(iv) => {
                    buf.push(1_u8);
                    let iv_form = iv.form_descriptor();
                    buf.push(iv_form.wire_code());
                    let iv_view = iv
                        .decode_receipt(IntervalIndexReceiptParams {
                            accepted_form: iv_form,
                        })
                        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
                    buf.extend_from_slice(&iv_view.interval.to_be_bytes());
                }
            }
            buf.push(minimum_tier.wire_code());
        }
        ServiceDeduplicationIdentity::MerkleArtifact { artifact_root } => {
            buf.push(5_u8);
            buf.push(artifact_root.scheme_id().wire_code());
            buf.extend_from_slice(artifact_root.as_bytes());
        }
        ServiceDeduplicationIdentity::HostResource { resource_label } => {
            buf.push(6_u8);
            push_len_prefixed(buf, resource_label.as_bytes())?;
        }
    }
    Ok(())
}

pub(super) fn decode_optional_deduplication(
    cursor: &mut ByteCursor<'_>,
) -> Result<Option<ServiceDeduplicationIdentity>, RedbStorageFailureKind> {
    let params = match cursor.take_u8()? {
        0_u8 => return Ok(None),
        1_u8 => {
            let namespace = Caip2ChainNamespace::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                namespace,
                chain_id: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let action_kind = IntentActionKind::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let acting_principal = decode_principal_id(cursor)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode,
                counter: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id,
                action_kind,
                acting_principal,
                intent_nonce,
            }
        }
        2_u8 => {
            let namespace = Caip2ChainNamespace::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                namespace,
                chain_id: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let verifier_key_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode,
                nonce: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            ServiceDeduplicationIdentityConstructorParams::ClaimVoucher {
                chain_id,
                verifier_key_id,
                voucher_nonce,
            }
        }
        3_u8 => {
            let acting_principal = decode_principal_id(cursor)?;
            let pq_commitment_form =
                PqKeyCommitmentFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let rotation_counter = cursor.take_u64()?;
            ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                acting_principal,
                pq_commitment_form,
                signer_scheme,
                replay_mode,
                rotation_counter,
            }
        }
        4_u8 => {
            let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView {
                    bytes: cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
                },
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let entitlement_id = match cursor.take_u8()? {
                0_u8 => None,
                1_u8 => {
                    let ent_form =
                        EntitlementIdFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
                    let view = match ent_form {
                        EntitlementIdFormDescriptor::EvmUint256 => {
                            EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                                bytes: cursor.take_fixed::<EVM_UINT256_ENTITLEMENT_ID_BYTES>()?,
                            })
                        }
                        EntitlementIdFormDescriptor::ProtocolBytes64 => {
                            EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                                bytes: cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
                            })
                        }
                    };
                    Some(
                        EntitlementId::try_new(EntitlementIdConstructorParams {
                            form_descriptor: ent_form,
                            view,
                        })
                        .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
                    )
                }
                _ => return Err(RedbStorageFailureKind::RecordFraming),
            };
            let interval_index = match cursor.take_u8()? {
                0_u8 => None,
                1_u8 => {
                    let iv_form =
                        IntervalIndexFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
                    Some(
                        IntervalIndex::try_new(IntervalIndexConstructorParams {
                            form_descriptor: iv_form,
                            view: IntervalIndexView {
                                interval: cursor.take_u64()?,
                            },
                        })
                        .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
                    )
                }
                _ => return Err(RedbStorageFailureKind::RecordFraming),
            };
            let minimum_tier = SettlementTierIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            ServiceDeduplicationIdentityConstructorParams::RegistryDeployment {
                deployment_id,
                entitlement_id,
                interval_index,
                minimum_tier,
            }
        }
        5_u8 => {
            let scheme_id = CommitmentSchemeId::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let bytes = cursor.take_fixed::<MERKLE_ROOT_BYTE_LENGTH>()?;
            let artifact_root =
                MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
                    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            ServiceDeduplicationIdentityConstructorParams::MerkleArtifact { artifact_root }
        }
        6_u8 => ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: cursor.take_string()?,
        },
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    ServiceDeduplicationIdentity::try_new(params)
        .map(Some)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

pub(super) fn encode_signed_intent_view(view: &SignedIntentView) -> AdapterBytesReturn {
    let mut out = Vec::new();
    match view {
        SignedIntentView::EvmEip712(v) => {
            out.push(1_u8);
            out.extend_from_slice(&v.chain_id.to_be_bytes());
            out.extend_from_slice(&v.target_contract);
            out.extend_from_slice(&v.acting_identity);
            out.push(v.action_kind.wire_code());
            out.push(v.intent_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.intent_nonce.counter().to_be_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            out.extend_from_slice(&v.eip712_domain_separator);
            out.extend_from_slice(&v.eip712_struct_hash);
            push_len_prefixed(&mut out, &v.call_payload)?;
            out.extend_from_slice(&v.signer_scheme.wire_code().to_be_bytes());
            out.extend_from_slice(&v.signer_key_commitment);
            push_len_prefixed(&mut out, &v.signature_bytes)?;
        }
        SignedIntentView::PqNativeMlDsa87(v) => {
            out.push(2_u8);
            out.extend_from_slice(&v.chain_id.to_be_bytes());
            out.extend_from_slice(&v.target_contract);
            out.extend_from_slice(&v.acting_identity);
            out.push(v.action_kind.wire_code());
            out.push(v.intent_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.intent_nonce.counter().to_be_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            out.extend_from_slice(&v.unsigned_intent_digest);
            push_len_prefixed(&mut out, &v.call_payload)?;
            out.extend_from_slice(&v.signer_scheme.wire_code().to_be_bytes());
            out.extend_from_slice(&v.signer_key_commitment);
            push_len_prefixed(&mut out, &v.signature_bytes)?;
        }
    }
    Ok(out)
}

pub(super) fn decode_signed_intent_view(
    bytes: &[u8],
) -> Result<SignedIntentView, RedbStorageFailureKind> {
    let mut cursor = ByteCursor::new(bytes);
    let view = match cursor.take_u8()? {
        1_u8 => {
            let chain_id = cursor.take_u64()?;
            let target_contract = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let acting_identity = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let action_kind = IntentActionKind::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode,
                counter: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let eip712_domain_separator = cursor.take_fixed::<EIP712_HASH_BYTES>()?;
            let eip712_struct_hash = cursor.take_fixed::<EIP712_HASH_BYTES>()?;
            let call_payload = cursor.take_vec()?;
            let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let signer_key_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let signature_bytes = cursor.take_vec()?;
            SignedIntentView::EvmEip712(EvmSignedIntentView {
                chain_id,
                target_contract,
                acting_identity,
                action_kind,
                intent_nonce,
                expires_at_unix_seconds,
                eip712_domain_separator,
                eip712_struct_hash,
                call_payload,
                signer_scheme,
                signer_key_commitment,
                signature_bytes,
            })
        }
        2_u8 => {
            let chain_id = cursor.take_u64()?;
            let target_contract = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let acting_identity = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let action_kind = IntentActionKind::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode,
                counter: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let unsigned_intent_digest = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let call_payload = cursor.take_vec()?;
            let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let signer_key_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let signature_bytes = cursor.take_vec()?;
            SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
                chain_id,
                target_contract,
                acting_identity,
                action_kind,
                intent_nonce,
                expires_at_unix_seconds,
                unsigned_intent_digest,
                call_payload,
                signer_scheme,
                signer_key_commitment,
                signature_bytes,
            })
        }
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    cursor.finish()?;
    Ok(view)
}
