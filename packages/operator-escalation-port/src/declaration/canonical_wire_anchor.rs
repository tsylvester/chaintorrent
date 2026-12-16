//! Canonical `V1` wire encoder and fail-closed receipt decoder for [`super::ProtocolEscalationAnchor`] and [`super::EscalationReplayWitness`].

use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, CompatibilitySuiteId,
    CompatibilitySuiteIdConstructorParams, CompatibilitySuiteIdFormDescriptor,
    CompatibilitySuiteIdReceiptParams, CompatibilitySuiteIdView, DeploymentId,
    DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    DeploymentIdView, DigestBytes64PaymentAssetView, EVM_PRINCIPAL_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdReceiptParams,
    EntitlementIdView, EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexReceiptParams,
    IntervalIndexView, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
    PaymentAssetId, PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor,
    PaymentAssetIdReceiptParams, PaymentAssetIdView, PaymentAssetKindIdentifier, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimProofClassIdentifier, IntentActionKind, IntentNonce,
    IntentNonceConstructorParams, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    HandshakeKeyCommitmentView, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::canonical_wire::{CanonicalFrameReader, CanonicalFrameWriter};
use super::interface::EscalationProtocolProfile;
use super::interface_error::{
    InternalProtocolAnchorReturn, InternalReplayWitnessReturn, InternalUnitReturn,
    OperatorEscalationDeclarationError,
};
use super::interface_forms_and_products::{EscalationReplayWitness, ProtocolEscalationAnchor};

const EVM_UINT256_BYTES: usize = 32;

fn write_replay_witness(
    writer: &mut CanonicalFrameWriter,
    witness: EscalationReplayWitness,
) -> InternalUnitReturn {
    match witness {
        EscalationReplayWitness::AccountIntent {
            action_kind,
            intent_nonce,
        } => {
            writer.push_byte(1_u8)?;
            writer.push_byte(action_kind.wire_code())?;
            writer.push_byte(intent_nonce.replay_mode().wire_code())?;
            writer.push_u64_le(intent_nonce.counter())
        }
        EscalationReplayWitness::EscrowClaimVoucher {
            proof_class,
            voucher_nonce,
        } => {
            writer.push_byte(2_u8)?;
            writer.push_byte(proof_class.wire_code())?;
            writer.push_byte(voucher_nonce.replay_mode().wire_code())?;
            writer.push_u64_le(voucher_nonce.nonce())
        }
        EscalationReplayWitness::AnchorKeyRotation {
            rotation_counter,
            replay_mode,
        } => {
            writer.push_byte(3_u8)?;
            writer.push_byte(replay_mode.wire_code())?;
            writer.push_u64_le(rotation_counter)
        }
    }
}

fn read_replay_witness(reader: &mut CanonicalFrameReader<'_>) -> InternalReplayWitnessReturn {
    match reader.read_byte()? {
        1_u8 => {
            let action_kind = IntentActionKind::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::KeyCommitment)?;
            let counter = reader.read_u64_le()?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode,
                counter,
            })
            .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)?;
            Ok(EscalationReplayWitness::AccountIntent {
                action_kind,
                intent_nonce,
            })
        }
        2_u8 => {
            let proof_class = ClaimProofClassIdentifier::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::KeyCommitment)?;
            let nonce = reader.read_u64_le()?;
            let voucher_nonce =
                VoucherNonce::try_new(VoucherNonceConstructorParams { replay_mode, nonce })
                    .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)?;
            Ok(EscalationReplayWitness::EscrowClaimVoucher {
                proof_class,
                voucher_nonce,
            })
        }
        3_u8 => {
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::KeyCommitment)?;
            let rotation_counter = reader.read_u64_le()?;
            if replay_mode != ReplayKeyingModeIdentifier::RotationCounter || rotation_counter == 0 {
                return Err(
                    OperatorEscalationDeclarationError::InvalidRotationReplayWitness {
                        replay_mode,
                        rotation_counter,
                    },
                );
            }
            Ok(EscalationReplayWitness::AnchorKeyRotation {
                rotation_counter,
                replay_mode,
            })
        }
        tag_value => {
            Err(OperatorEscalationDeclarationError::MalformedReplayWitnessTag { tag_value })
        }
    }
}

pub(super) fn write_protocol_anchor(
    writer: &mut CanonicalFrameWriter,
    anchor: &ProtocolEscalationAnchor,
) -> InternalUnitReturn {
    writer.push_length_prefixed_str(anchor.caip2_chain_id.as_caip2_text())?;
    match anchor.deployment_id {
        None => writer.push_byte(0_u8)?,
        Some(ref dep) => {
            let view = dep
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep.form_descriptor(),
                })
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(dep.form_descriptor().wire_code())?;
            writer.push_slice(&view.bytes)?;
        }
    }
    match anchor.compatibility_suite_id {
        None => writer.push_byte(0_u8)?,
        Some(ref suite) => {
            let view = suite
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: suite.form_descriptor(),
                })
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(suite.form_descriptor().wire_code())?;
            writer.push_slice(&view.bytes)?;
        }
    }
    match anchor.parameter_set_digest {
        None => writer.push_byte(0_u8)?,
        Some(ref digest) => {
            let view = digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: digest.form_descriptor(),
                })
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(digest.form_descriptor().wire_code())?;
            writer.push_slice(&view.bytes)?;
        }
    }
    match anchor.principal_id {
        None => writer.push_byte(0_u8)?,
        Some(ref principal) => {
            let form = principal.form_descriptor();
            let view = principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: form,
                })
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(form.wire_code())?;
            match view {
                PrincipalIdView::EvmBytes20(v) => writer.push_slice(&v.bytes)?,
                PrincipalIdView::ProtocolBytes64(v) => writer.push_slice(&v.bytes)?,
            }
        }
    }
    match anchor.entitlement_id {
        None => writer.push_byte(0_u8)?,
        Some(ref entitlement) => {
            let form = entitlement.form_descriptor();
            let view = entitlement
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: form,
                })
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(form.wire_code())?;
            match view {
                EntitlementIdView::EvmUint256(v) => writer.push_slice(&v.bytes)?,
                EntitlementIdView::ProtocolBytes64(v) => writer.push_slice(&v.bytes)?,
            }
        }
    }
    match anchor.interval_index {
        None => writer.push_byte(0_u8)?,
        Some(ref interval) => {
            let form = interval.form_descriptor();
            let view = interval
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: form,
                })
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(form.wire_code())?;
            writer.push_u64_le(view.interval)?;
        }
    }
    match anchor.settlement_tier {
        None => writer.push_byte(0_u8)?,
        Some(tier) => {
            writer.push_byte(1_u8)?;
            writer.push_byte(tier.wire_code())?;
        }
    }
    match anchor.payment_asset_id {
        None => writer.push_byte(0_u8)?,
        Some(ref asset) => {
            let form = asset.form_descriptor();
            let view = asset
                .decode_receipt(PaymentAssetIdReceiptParams {
                    accepted_form: form,
                })
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(form.wire_code())?;
            match view {
                PaymentAssetIdView::Digest(v) => writer.push_slice(&v.asset_id)?,
                PaymentAssetIdView::Caip19Native(v)
                | PaymentAssetIdView::Caip19ContractAsset(v) => {
                    writer.push_byte(v.asset_kind.wire_code())?;
                    writer.push_slice(&v.asset_id)?;
                    writer.push_length_prefixed_str(&v.caip19_asset_type)?;
                }
            }
        }
    }
    match anchor.handshake_key_commitment {
        None => writer.push_byte(0_u8)?,
        Some(ref hk) => {
            let form = hk.form_descriptor();
            let view = hk
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: form,
                })
                .map_err(OperatorEscalationDeclarationError::KeyCommitment)?;
            writer.push_byte(1_u8)?;
            writer.push_byte(form.wire_code())?;
            writer.push_u16_le(view.scheme_id.wire_code())?;
            writer.push_slice(&view.commitment)?;
        }
    }
    match anchor.credential_form {
        None => writer.push_byte(0_u8)?,
        Some(cred) => {
            writer.push_byte(1_u8)?;
            writer.push_byte(cred.wire_code())?;
        }
    }
    match anchor.replay_witness {
        None => writer.push_byte(0_u8),
        Some(witness) => {
            writer.push_byte(1_u8)?;
            write_replay_witness(writer, witness)
        }
    }
}

pub(super) fn read_protocol_anchor(
    reader: &mut CanonicalFrameReader<'_>,
    profile: EscalationProtocolProfile,
) -> InternalProtocolAnchorReturn {
    let caip2_text = reader.read_length_prefixed_str()?;
    let caip2_chain_id = Caip2ChainId::try_from_caip2_text(caip2_text)
        .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)?;
    if let Some(expected_namespace) = profile.expected_caip2_namespace() {
        let actual_namespace = caip2_chain_id.namespace();
        if actual_namespace != expected_namespace {
            return Err(
                OperatorEscalationDeclarationError::ProtocolChainNamespaceMismatch {
                    expected_namespace,
                    actual_namespace,
                },
            );
        }
    }
    let deployment_id = if reader.read_option_flag()? {
        let form_descriptor = DeploymentIdFormDescriptor::try_from_wire_code(reader.read_byte()?)
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
        let bytes = reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
        Some(
            DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor,
                view: DeploymentIdView { bytes },
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let compatibility_suite_id = if reader.read_option_flag()? {
        let form_descriptor =
            CompatibilitySuiteIdFormDescriptor::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
        let bytes = reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
        Some(
            CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
                form_descriptor,
                view: CompatibilitySuiteIdView { bytes },
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let parameter_set_digest = if reader.read_option_flag()? {
        let form_descriptor =
            ParameterSetDigestFormDescriptor::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
        let bytes = reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
        Some(
            ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                form_descriptor,
                view: ParameterSetDigestView { bytes },
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let principal_id = if reader.read_option_flag()? {
        let form_descriptor = PrincipalIdFormDescriptor::try_from_wire_code(reader.read_byte()?)
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
        if let Some(expected_form) = profile.expected_principal_form()
            && form_descriptor != expected_form
        {
            return Err(
                OperatorEscalationDeclarationError::ProtocolPrincipalFormMismatch {
                    expected_form,
                    actual_form: form_descriptor,
                },
            );
        }
        let view = match form_descriptor {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: reader.read_fixed::<EVM_PRINCIPAL_ID_BYTES>()?,
                })
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
                })
            }
        };
        Some(
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor,
                view,
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let entitlement_id = if reader.read_option_flag()? {
        let form_descriptor = EntitlementIdFormDescriptor::try_from_wire_code(reader.read_byte()?)
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
        if let Some(expected_form) = profile.expected_entitlement_form()
            && form_descriptor != expected_form
        {
            return Err(
                OperatorEscalationDeclarationError::ProtocolEntitlementFormMismatch {
                    expected_form,
                    actual_form: form_descriptor,
                },
            );
        }
        let view = match form_descriptor {
            EntitlementIdFormDescriptor::EvmUint256 => {
                EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                    bytes: reader.read_fixed::<EVM_UINT256_BYTES>()?,
                })
            }
            EntitlementIdFormDescriptor::ProtocolBytes64 => {
                EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                    bytes: reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
                })
            }
        };
        Some(
            EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor,
                view,
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let interval_index = if reader.read_option_flag()? {
        let form_descriptor = IntervalIndexFormDescriptor::try_from_wire_code(reader.read_byte()?)
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
        let interval = reader.read_u64_le()?;
        Some(
            IntervalIndex::try_new(IntervalIndexConstructorParams {
                form_descriptor,
                view: IntervalIndexView { interval },
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let settlement_tier = if reader.read_option_flag()? {
        Some(
            SettlementTierIdentifier::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let payment_asset_id = if reader.read_option_flag()? {
        let form_descriptor = PaymentAssetIdFormDescriptor::try_from_wire_code(reader.read_byte()?)
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
        let view = match form_descriptor {
            PaymentAssetIdFormDescriptor::Digest => {
                PaymentAssetIdView::Digest(DigestBytes64PaymentAssetView {
                    asset_id: reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
                })
            }
            PaymentAssetIdFormDescriptor::Caip19Native => {
                let asset_kind =
                    PaymentAssetKindIdentifier::try_from_wire_code(reader.read_byte()?)
                        .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
                let asset_id = reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let caip19_asset_type = reader.read_length_prefixed_str()?.to_owned();
                PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
                    asset_kind,
                    asset_id,
                    caip19_asset_type,
                })
            }
            PaymentAssetIdFormDescriptor::Caip19ContractAsset => {
                let asset_kind =
                    PaymentAssetKindIdentifier::try_from_wire_code(reader.read_byte()?)
                        .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
                let asset_id = reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let caip19_asset_type = reader.read_length_prefixed_str()?.to_owned();
                PaymentAssetIdView::Caip19ContractAsset(Caip19PaymentAssetView {
                    asset_kind,
                    asset_id,
                    caip19_asset_type,
                })
            }
        };
        Some(
            PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
                form_descriptor,
                view,
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?,
        )
    } else {
        None
    };
    let handshake_key_commitment = if reader.read_option_flag()? {
        let form_descriptor =
            HandshakeKeyCommitmentFormDescriptor::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::KeyCommitment)?;
        let scheme_id = SignatureSchemeId::try_from_wire_code(reader.read_u16_le()?)
            .map_err(OperatorEscalationDeclarationError::KeyCommitment)?;
        let commitment = reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
        Some(
            HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
                form_descriptor,
                view: HandshakeKeyCommitmentView {
                    scheme_id,
                    commitment,
                },
            })
            .map_err(OperatorEscalationDeclarationError::KeyCommitment)?,
        )
    } else {
        None
    };
    let credential_form = if reader.read_option_flag()? {
        Some(
            CredentialForm::try_from_wire_code(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::CredentialForms)?,
        )
    } else {
        None
    };
    let replay_witness = if reader.read_option_flag()? {
        Some(read_replay_witness(reader)?)
    } else {
        None
    };
    Ok(ProtocolEscalationAnchor {
        caip2_chain_id,
        deployment_id,
        compatibility_suite_id,
        parameter_set_digest,
        principal_id,
        entitlement_id,
        interval_index,
        settlement_tier,
        payment_asset_id,
        handshake_key_commitment,
        credential_form,
        replay_witness,
    })
}
