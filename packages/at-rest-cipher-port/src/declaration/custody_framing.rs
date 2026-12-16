//! Non-consuming deterministic custody framing and `try_new` reconstruction for `EnvelopeSecretKeyProduct`, `IssuanceSecretProduct`, and `SingleUseDeploymentId`.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    AlternativeDIssuanceSecretMaterialView, BonehBoyenIssuanceSecretMaterialView,
    C12MpIssuanceSecretMaterialView, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParams, IssuanceSecretProductReceiptParams, IssuanceSecretView,
    PAIRING_SCALAR_BYTES,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    DeploymentIdView, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
    SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDSecretKeyView, ElGamalRecipientSecretKeyView, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParams,
    EnvelopeSecretKeyProductReceiptParams, EnvelopeSecretKeyView, MlweEnvelopeSecretKeyView,
};

use super::interface::{
    AtRestCipherDeclarationError, AtRestCustodySubject, InternalAdmissionReturn,
    InternalBytesReturn, InternalSecretWrapperReturn, InternalUnitReturn,
    ReconstructCustodySubjectReturn,
};
use super::products_context::ByteCursor;

pub(super) fn wrap_staged_secret(
    form_descriptor: SecretFormDescriptor,
    staged_bytes: Vec<u8>,
) -> InternalSecretWrapperReturn {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes: staged_bytes,
    })
    .map_err(AtRestCipherDeclarationError::SecretWrapper)
}

pub(super) fn push_length_prefixed_slice(out: &mut Vec<u8>, slice: &[u8]) -> InternalUnitReturn {
    let len_u32 =
        u32::try_from(slice.len()).map_err(|_| AtRestCipherDeclarationError::ArithmeticOverflow)?;
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(slice);
    Ok(())
}

pub(super) fn read_length_prefixed_vec(cursor: &mut ByteCursor<'_>) -> InternalBytesReturn {
    let len = usize::try_from(cursor.read_u32_be()?)
        .map_err(|_| AtRestCipherDeclarationError::ArithmeticOverflow)?;
    Ok(cursor.read_slice(len)?.to_vec())
}

fn extract_suite_id_bytes(
    suite_id: &CompatibilitySuiteId,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let view = suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(AtRestCipherDeclarationError::DeploymentIdentity)?;
    Ok(view.bytes)
}

fn build_suite_id(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalAdmissionReturn<CompatibilitySuiteId> {
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes },
    })
    .map_err(AtRestCipherDeclarationError::DeploymentIdentity)
}

fn extract_param_digest_bytes(
    digest: &ParameterSetDigest,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let view = digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(AtRestCipherDeclarationError::DeploymentIdentity)?;
    Ok(view.bytes)
}

fn build_param_digest(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalAdmissionReturn<ParameterSetDigest> {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(AtRestCipherDeclarationError::DeploymentIdentity)
}

pub(super) fn stage_envelope_secret_key(
    product: &EnvelopeSecretKeyProduct,
    key_form: EnvelopeSecretKeyFormDescriptor,
) -> InternalSecretWrapperReturn {
    let _ = product
        .expose_for_custody()
        .map_err(AtRestCipherDeclarationError::EnvelopeForms)?;
    let view = product
        .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
            accepted_form: key_form,
        })
        .map_err(AtRestCipherDeclarationError::EnvelopeForms)?;
    let mut buf = Vec::new();
    buf.push(key_form.wire_code());
    match view {
        EnvelopeSecretKeyView::ModuleLweCat5Recipient(m)
        | EnvelopeSecretKeyView::ModuleLweCat3Recipient(m) => {
            buf.extend_from_slice(&extract_suite_id_bytes(&m.suite_id)?);
            if let Err(err) =
                push_length_prefixed_slice(&mut buf, m.short_secret_s_b.expose_secret_bytes())
            {
                buf.fill(0_u8);
                return Err(err);
            }
        }
        EnvelopeSecretKeyView::ElGamalBls12_381Recipient(m)
        | EnvelopeSecretKeyView::ElGamalBn254Recipient(m) => {
            buf.extend_from_slice(&extract_suite_id_bytes(&m.suite_id)?);
            buf.extend_from_slice(m.scalar_x.expose_secret_bytes());
            buf.extend_from_slice(m.scalar_y.expose_secret_bytes());
        }
        EnvelopeSecretKeyView::AlternativeDDualRecipient(m) => {
            buf.extend_from_slice(&extract_suite_id_bytes(&m.suite_id)?);
            buf.extend_from_slice(m.scalar_x.expose_secret_bytes());
            buf.extend_from_slice(m.scalar_y.expose_secret_bytes());
            if let Err(err) =
                push_length_prefixed_slice(&mut buf, m.short_secret_s_b.expose_secret_bytes())
            {
                buf.fill(0_u8);
                return Err(err);
            }
        }
        EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(_) => {
            buf.fill(0_u8);
            return Err(
                AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                    target_kind: super::interface::AtRestPlaintextTargetKind::EnvelopeSecretKey,
                    material_kind: Some(key_form.secret_material_kind()),
                },
            );
        }
    }
    let declared_byte_length = buf.len();
    wrap_staged_secret(
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length,
        },
        buf,
    )
}

pub(super) fn reconstruct_envelope_secret_key(
    key_form: EnvelopeSecretKeyFormDescriptor,
    raw_bytes: &[u8],
) -> ReconstructCustodySubjectReturn {
    let mut cursor = ByteCursor::new(raw_bytes);
    let wire_form = EnvelopeSecretKeyFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(AtRestCipherDeclarationError::EnvelopeForms)?;
    if wire_form != key_form {
        return Err(AtRestCipherDeclarationError::PlaintextFormMismatch {
            expected_form: super::interface::AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
                key_form,
            },
            actual_form: super::interface::AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
                key_form: wire_form,
            },
        });
    }
    let view = match key_form {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
            let suite_id = build_suite_id(cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?)?;
            let sb_vec = read_length_prefixed_vec(&mut cursor)?;
            cursor.finish_empty()?;
            let sb_len = sb_vec.len();
            let short_secret_s_b = wrap_staged_secret(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: sb_len,
                },
                sb_vec,
            )?;
            let inner = MlweEnvelopeSecretKeyView {
                suite_id,
                short_secret_s_b,
            };
            if key_form == EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient {
                EnvelopeSecretKeyView::ModuleLweCat5Recipient(inner)
            } else {
                EnvelopeSecretKeyView::ModuleLweCat3Recipient(inner)
            }
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
        | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            let suite_id = build_suite_id(cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?)?;
            let x_bytes = cursor.read_fixed::<PAIRING_SCALAR_BYTES>()?;
            let y_bytes = cursor.read_fixed::<PAIRING_SCALAR_BYTES>()?;
            cursor.finish_empty()?;
            let scalar_x = wrap_staged_secret(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                x_bytes.to_vec(),
            )?;
            let scalar_y = wrap_staged_secret(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                y_bytes.to_vec(),
            )?;
            let inner = ElGamalRecipientSecretKeyView {
                suite_id,
                scalar_x,
                scalar_y,
            };
            if key_form == EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient {
                EnvelopeSecretKeyView::ElGamalBls12_381Recipient(inner)
            } else {
                EnvelopeSecretKeyView::ElGamalBn254Recipient(inner)
            }
        }
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
            let suite_id = build_suite_id(cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?)?;
            let x_bytes = cursor.read_fixed::<PAIRING_SCALAR_BYTES>()?;
            let y_bytes = cursor.read_fixed::<PAIRING_SCALAR_BYTES>()?;
            let sb_vec = read_length_prefixed_vec(&mut cursor)?;
            cursor.finish_empty()?;
            let sb_len = sb_vec.len();
            let short_secret_s_b = wrap_staged_secret(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: sb_len,
                },
                sb_vec,
            )?;
            let scalar_x = wrap_staged_secret(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                x_bytes.to_vec(),
            )?;
            let scalar_y = wrap_staged_secret(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                y_bytes.to_vec(),
            )?;
            EnvelopeSecretKeyView::AlternativeDDualRecipient(AlternativeDSecretKeyView {
                suite_id,
                short_secret_s_b,
                scalar_x,
                scalar_y,
            })
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            return Err(
                AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                    target_kind: super::interface::AtRestPlaintextTargetKind::EnvelopeSecretKey,
                    material_kind: Some(key_form.secret_material_kind()),
                },
            );
        }
    };
    let product = EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
        form_descriptor: key_form,
        view,
    })
    .map_err(AtRestCipherDeclarationError::EnvelopeForms)?;
    Ok(AtRestCustodySubject::EnvelopeSecretKey(product))
}

pub(super) fn stage_issuance_secret(
    product: &IssuanceSecretProduct,
    issuance_form: IssuanceSecretFormDescriptor,
) -> InternalSecretWrapperReturn {
    let _ = product
        .expose_for_custody()
        .map_err(AtRestCipherDeclarationError::CredentialForms)?;
    let view = product
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: issuance_form,
        })
        .map_err(AtRestCipherDeclarationError::CredentialForms)?;
    let mut buf = Vec::new();
    buf.push(issuance_form.wire_code());
    match view {
        IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
            buf.extend_from_slice(&extract_param_digest_bytes(&m.parameter_set_digest)?);
            if let Err(err) =
                push_length_prefixed_slice(&mut buf, m.trapdoor_t0.expose_secret_bytes())
            {
                buf.fill(0_u8);
                return Err(err);
            }
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(m)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
        | IssuanceSecretView::BonehBoyenBn254Asset(m)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => {
            buf.extend_from_slice(&extract_param_digest_bytes(&m.parameter_set_digest)?);
            buf.extend_from_slice(m.master_scalar_alpha.expose_secret_bytes());
        }
        IssuanceSecretView::AlternativeDDualEntitlement(m) => {
            buf.extend_from_slice(&extract_param_digest_bytes(&m.parameter_set_digest)?);
            buf.extend_from_slice(m.master_scalar_alpha.expose_secret_bytes());
            if let Err(err) =
                push_length_prefixed_slice(&mut buf, m.trapdoor_t0.expose_secret_bytes())
            {
                buf.fill(0_u8);
                return Err(err);
            }
        }
    }
    let declared_byte_length = buf.len();
    wrap_staged_secret(
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        buf,
    )
}

pub(super) fn reconstruct_issuance_secret(
    issuance_form: IssuanceSecretFormDescriptor,
    raw_bytes: &[u8],
) -> ReconstructCustodySubjectReturn {
    let mut cursor = ByteCursor::new(raw_bytes);
    let wire_form = IssuanceSecretFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(AtRestCipherDeclarationError::CredentialForms)?;
    if wire_form != issuance_form {
        return Err(AtRestCipherDeclarationError::PlaintextFormMismatch {
            expected_form: super::interface::AtRestPlaintextFormDescriptor::IssuanceSecret {
                issuance_form,
            },
            actual_form: super::interface::AtRestPlaintextFormDescriptor::IssuanceSecret {
                issuance_form: wire_form,
            },
        });
    }
    let parameter_set_digest =
        build_param_digest(cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?)?;
    let view = match issuance_form {
        IssuanceSecretFormDescriptor::C12MpCat5Asset
        | IssuanceSecretFormDescriptor::C12MpCat3Asset => {
            let t0_vec = read_length_prefixed_vec(&mut cursor)?;
            cursor.finish_empty()?;
            let t0_len = t0_vec.len();
            let trapdoor_t0 = wrap_staged_secret(
                SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: t0_len,
                },
                t0_vec,
            )?;
            let inner = C12MpIssuanceSecretMaterialView {
                parameter_set_digest,
                trapdoor_t0,
            };
            if issuance_form == IssuanceSecretFormDescriptor::C12MpCat5Asset {
                IssuanceSecretView::C12MpCat5Asset(inner)
            } else {
                IssuanceSecretView::C12MpCat3Asset(inner)
            }
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
        | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
        | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
        | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
            let alpha_bytes = cursor.read_fixed::<PAIRING_SCALAR_BYTES>()?;
            cursor.finish_empty()?;
            let master_scalar_alpha = wrap_staged_secret(
                SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                alpha_bytes.to_vec(),
            )?;
            let inner = BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest,
                master_scalar_alpha,
            };
            match issuance_form {
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset => {
                    IssuanceSecretView::BonehBoyenBls12_381Asset(inner)
                }
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement => {
                    IssuanceSecretView::BonehBoyenBls12_381Entitlement(inner)
                }
                IssuanceSecretFormDescriptor::BonehBoyenBn254Asset => {
                    IssuanceSecretView::BonehBoyenBn254Asset(inner)
                }
                IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
                    IssuanceSecretView::BonehBoyenBn254Entitlement(inner)
                }
                IssuanceSecretFormDescriptor::C12MpCat5Asset
                | IssuanceSecretFormDescriptor::AlternativeDDualEntitlement
                | IssuanceSecretFormDescriptor::C12MpCat3Asset => {
                    return Err(AtRestCipherDeclarationError::ArithmeticOverflow);
                }
            }
        }
        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
            let alpha_bytes = cursor.read_fixed::<PAIRING_SCALAR_BYTES>()?;
            let t0_vec = read_length_prefixed_vec(&mut cursor)?;
            cursor.finish_empty()?;
            let t0_len = t0_vec.len();
            let master_scalar_alpha = wrap_staged_secret(
                SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                alpha_bytes.to_vec(),
            )?;
            let trapdoor_t0 = wrap_staged_secret(
                SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: t0_len,
                },
                t0_vec,
            )?;
            IssuanceSecretView::AlternativeDDualEntitlement(
                AlternativeDIssuanceSecretMaterialView {
                    parameter_set_digest,
                    trapdoor_t0,
                    master_scalar_alpha,
                },
            )
        }
    };
    let product = IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
        form_descriptor: issuance_form,
        view,
    })
    .map_err(AtRestCipherDeclarationError::CredentialForms)?;
    Ok(AtRestCustodySubject::IssuanceSecret(product))
}

pub(super) fn stage_allocated_deployment_id(
    product: &SingleUseDeploymentId,
    deployment_form: DeploymentIdFormDescriptor,
) -> InternalSecretWrapperReturn {
    let view = product
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: deployment_form,
        })
        .map_err(AtRestCipherDeclarationError::DeploymentIdentity)?;
    wrap_staged_secret(
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: BYTES64_IDENTIFIER_BYTES,
        },
        view.bytes.to_vec(),
    )
}

pub(super) fn reconstruct_allocated_deployment_id(
    deployment_form: DeploymentIdFormDescriptor,
    raw_bytes: &[u8],
) -> ReconstructCustodySubjectReturn {
    let mut cursor = ByteCursor::new(raw_bytes);
    let bytes = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    cursor.finish_empty()?;
    let product = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
        form_descriptor: deployment_form,
        view: DeploymentIdView { bytes },
    })
    .map_err(AtRestCipherDeclarationError::DeploymentIdentity)?;
    Ok(AtRestCustodySubject::AllocatedDeploymentId(product))
}
