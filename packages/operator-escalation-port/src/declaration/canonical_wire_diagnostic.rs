//! Canonical `V1` wire encoder and fail-closed receipt decoder for [`super::CustodiedMaterialSummary`], [`super::EscalationDiagnosticContext`], and [`super::CompensationStepSummary`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, MerkleRoot, MerkleRootConstructorParams,
};

use super::canonical_wire::{
    CanonicalFrameReader, CanonicalFrameWriter, read_fencing_token, read_input_fingerprint,
    read_stage_key, write_fencing_token, write_input_fingerprint, write_stage_key,
};
use super::interface::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, MAX_COMPENSATION_TRAIL_STEPS, MERKLE_ROOT_BYTE_LENGTH,
    MIN_COMPENSATION_TRAIL_STEPS, OperatorRecoveryAction,
};
use super::interface_error::{
    InternalCompensationStepReturn, InternalCompensationStepsReturn, InternalContentAnchorReturn,
    InternalCustodySummaryReturn, InternalDiagnosticReturn, InternalMerkleRoleReturn,
    InternalPublicSingleUseKindReturn, InternalSecretFormReturn, InternalSecretMaterialKindReturn,
    InternalSingleUseFormReturn, InternalUnitReturn, OperatorEscalationDeclarationError,
};
use super::interface_forms_and_products::{
    CompensationStepSummary, ContentCommitmentAnchor, CustodiedMaterialSummary,
    EscalationDiagnosticContext,
};

fn secret_material_kind_from_tag(tag_value: u8) -> InternalSecretMaterialKindReturn {
    for candidate in SecretMaterialKind::ALL {
        if candidate.tag() == tag_value {
            return Ok(candidate);
        }
    }
    Err(OperatorEscalationDeclarationError::MalformedSecretMaterialTag { tag_value })
}

fn build_secret_form_descriptor(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match material_kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

fn write_secret_form(
    writer: &mut CanonicalFrameWriter,
    secret_form: SecretFormDescriptor,
) -> InternalUnitReturn {
    writer.push_byte(secret_form.material_kind().tag())?;
    writer.push_usize_as_u64_le(secret_form.declared_byte_length())
}

fn read_secret_form(reader: &mut CanonicalFrameReader<'_>) -> InternalSecretFormReturn {
    let kind = secret_material_kind_from_tag(reader.read_byte()?)?;
    let declared_byte_length = reader.read_u64_as_usize()?;
    Ok(build_secret_form_descriptor(kind, declared_byte_length))
}

fn public_single_use_kind_from_tag(tag_value: u8) -> InternalPublicSingleUseKindReturn {
    for candidate in PublicSingleUseMaterialKind::ALL {
        if candidate.tag() == tag_value {
            return Ok(candidate);
        }
    }
    Err(OperatorEscalationDeclarationError::MalformedPublicSingleUseMaterialTag { tag_value })
}

fn write_single_use_form(
    writer: &mut CanonicalFrameWriter,
    single_use_form: SingleUseFormDescriptor,
) -> InternalUnitReturn {
    match single_use_form {
        SingleUseFormDescriptor::Unscoped { secret_form } => {
            writer.push_byte(1_u8)?;
            write_secret_form(writer, secret_form)
        }
        SingleUseFormDescriptor::AssetScoped { secret_form } => {
            writer.push_byte(2_u8)?;
            write_secret_form(writer, secret_form)
        }
        SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            writer.push_byte(3_u8)?;
            write_secret_form(writer, secret_form)
        }
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length,
        } => {
            writer.push_byte(4_u8)?;
            writer.push_byte(material_kind.tag())?;
            writer.push_usize_as_u64_le(declared_byte_length)
        }
    }
}

fn read_single_use_form(reader: &mut CanonicalFrameReader<'_>) -> InternalSingleUseFormReturn {
    match reader.read_byte()? {
        1_u8 => Ok(SingleUseFormDescriptor::Unscoped {
            secret_form: read_secret_form(reader)?,
        }),
        2_u8 => Ok(SingleUseFormDescriptor::AssetScoped {
            secret_form: read_secret_form(reader)?,
        }),
        3_u8 => Ok(SingleUseFormDescriptor::EntitlementScoped {
            secret_form: read_secret_form(reader)?,
        }),
        4_u8 => {
            let material_kind = public_single_use_kind_from_tag(reader.read_byte()?)?;
            let declared_byte_length = reader.read_u64_as_usize()?;
            Ok(SingleUseFormDescriptor::PublicUnscoped {
                material_kind,
                declared_byte_length,
            })
        }
        tag_value => {
            Err(OperatorEscalationDeclarationError::MalformedSingleUseFormTag { tag_value })
        }
    }
}

fn merkle_object_role_from_wire_code(wire_code: u8) -> InternalMerkleRoleReturn {
    for candidate in MerkleObjectRole::ALL {
        if candidate.wire_code() == wire_code {
            return Ok(candidate);
        }
    }
    Err(OperatorEscalationDeclarationError::MalformedMerkleObjectRoleWireCode { wire_code })
}

fn write_content_commitment(
    writer: &mut CanonicalFrameWriter,
    anchor: ContentCommitmentAnchor,
) -> InternalUnitReturn {
    writer.push_byte(anchor.object_role.wire_code())?;
    writer.push_byte(anchor.merkle_root.scheme_id().wire_code())?;
    writer.push_slice(anchor.merkle_root.as_bytes())
}

fn read_content_commitment(reader: &mut CanonicalFrameReader<'_>) -> InternalContentAnchorReturn {
    let object_role = merkle_object_role_from_wire_code(reader.read_byte()?)?;
    let scheme_id = CommitmentSchemeId::try_from_wire_code(reader.read_byte()?)
        .map_err(OperatorEscalationDeclarationError::MerkleCommitment)?;
    let bytes = reader.read_fixed::<MERKLE_ROOT_BYTE_LENGTH>()?;
    let merkle_root = MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .map_err(OperatorEscalationDeclarationError::MerkleCommitment)?;
    Ok(ContentCommitmentAnchor {
        object_role,
        merkle_root,
    })
}

fn write_custodied_material(
    writer: &mut CanonicalFrameWriter,
    summary: &CustodiedMaterialSummary,
) -> InternalUnitReturn {
    match summary.custodied_secret_form {
        None => writer.push_byte(0_u8)?,
        Some(secret_form) => {
            writer.push_byte(1_u8)?;
            write_secret_form(writer, secret_form)?;
        }
    }
    match summary.custodied_single_use_form {
        None => writer.push_byte(0_u8)?,
        Some(single_use_form) => {
            writer.push_byte(1_u8)?;
            write_single_use_form(writer, single_use_form)?;
        }
    }
    match summary.content_commitment {
        None => writer.push_byte(0_u8),
        Some(anchor) => {
            writer.push_byte(1_u8)?;
            write_content_commitment(writer, anchor)
        }
    }
}

fn read_custodied_material(reader: &mut CanonicalFrameReader<'_>) -> InternalCustodySummaryReturn {
    let custodied_secret_form = if reader.read_option_flag()? {
        Some(read_secret_form(reader)?)
    } else {
        None
    };
    let custodied_single_use_form = if reader.read_option_flag()? {
        Some(read_single_use_form(reader)?)
    } else {
        None
    };
    let content_commitment = if reader.read_option_flag()? {
        Some(read_content_commitment(reader)?)
    } else {
        None
    };
    Ok(CustodiedMaterialSummary {
        custodied_secret_form,
        custodied_single_use_form,
        content_commitment,
    })
}

pub(super) fn write_diagnostic_context(
    writer: &mut CanonicalFrameWriter,
    diagnostic: &EscalationDiagnosticContext,
) -> InternalUnitReturn {
    write_stage_key(writer, &diagnostic.idempotency_key)?;
    write_fencing_token(writer, diagnostic.fencing_token)?;
    write_input_fingerprint(writer, &diagnostic.input_fingerprint)?;
    writer.push_u64_le(diagnostic.escalated_at_unix_millis)?;
    writer.push_u32_le(diagnostic.attempt_count)?;
    match diagnostic.observed_settlement_fact {
        None => writer.push_byte(0_u8)?,
        Some(fact) => {
            writer.push_byte(1_u8)?;
            writer.push_byte(fact.tag())?;
        }
    }
    writer.push_byte(diagnostic.failed_capability.wire_code())?;
    writer.push_byte(diagnostic.degraded_dependency.wire_code())?;
    writer.push_byte(diagnostic.compatibility_status.wire_code())?;
    writer.push_byte(diagnostic.durable_job_state.wire_code())?;
    writer.push_byte(diagnostic.recovery_action.wire_code())?;
    write_custodied_material(writer, &diagnostic.custodied_material)
}

pub(super) fn read_diagnostic_context(
    reader: &mut CanonicalFrameReader<'_>,
) -> InternalDiagnosticReturn {
    let idempotency_key = read_stage_key(reader)?;
    let fencing_token = read_fencing_token(reader)?;
    let input_fingerprint = read_input_fingerprint(reader)?;
    let escalated_at_unix_millis = reader.read_u64_le()?;
    let attempt_count = reader.read_u32_le()?;
    let observed_settlement_fact = if reader.read_option_flag()? {
        Some(
            ObservedSettlementFactKind::from_tag(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)?,
        )
    } else {
        None
    };
    let failed_capability = EscalatedCapabilityKind::try_from_wire_code(reader.read_byte()?)?;
    let degraded_dependency = DegradedDependencyKind::try_from_wire_code(reader.read_byte()?)?;
    let compatibility_status =
        EscalationCompatibilityStatus::try_from_wire_code(reader.read_byte()?)?;
    let durable_job_state = EscalatedDurableJobState::try_from_wire_code(reader.read_byte()?)?;
    let recovery_action = OperatorRecoveryAction::try_from_wire_code(reader.read_byte()?)?;
    let custodied_material = read_custodied_material(reader)?;
    Ok(EscalationDiagnosticContext {
        idempotency_key,
        fencing_token,
        input_fingerprint,
        escalated_at_unix_millis,
        attempt_count,
        observed_settlement_fact,
        failed_capability,
        degraded_dependency,
        compatibility_status,
        durable_job_state,
        recovery_action,
        custodied_material,
    })
}

fn read_compensation_step(reader: &mut CanonicalFrameReader<'_>) -> InternalCompensationStepReturn {
    let step_key = read_stage_key(reader)?;
    let fencing_token = read_fencing_token(reader)?;
    let failed_capability = EscalatedCapabilityKind::try_from_wire_code(reader.read_byte()?)?;
    let observed_settlement_fact = if reader.read_option_flag()? {
        Some(
            ObservedSettlementFactKind::from_tag(reader.read_byte()?)
                .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)?,
        )
    } else {
        None
    };
    Ok(CompensationStepSummary {
        step_key,
        fencing_token,
        failed_capability,
        observed_settlement_fact,
    })
}

pub(super) fn write_compensation_steps(
    writer: &mut CanonicalFrameWriter,
    steps: &[CompensationStepSummary],
) -> InternalUnitReturn {
    let count_u32 = u32::try_from(steps.len())
        .map_err(|_| OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)?;
    writer.push_u32_le(count_u32)?;
    for step in steps {
        write_stage_key(writer, &step.step_key)?;
        write_fencing_token(writer, step.fencing_token)?;
        writer.push_byte(step.failed_capability.wire_code())?;
        match step.observed_settlement_fact {
            None => writer.push_byte(0_u8)?,
            Some(fact) => {
                writer.push_byte(1_u8)?;
                writer.push_byte(fact.tag())?;
            }
        }
    }
    Ok(())
}

pub(super) fn read_compensation_steps(
    reader: &mut CanonicalFrameReader<'_>,
) -> InternalCompensationStepsReturn {
    let count_u32 = reader.read_u32_le()?;
    let actual_steps = usize::try_from(count_u32)
        .map_err(|_| OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)?;
    if actual_steps < MIN_COMPENSATION_TRAIL_STEPS {
        return Err(OperatorEscalationDeclarationError::EmptyCompensationTrail);
    }
    if actual_steps > MAX_COMPENSATION_TRAIL_STEPS {
        return Err(
            OperatorEscalationDeclarationError::CompensationTrailExceedsMaximum {
                actual_steps,
                max_steps: MAX_COMPENSATION_TRAIL_STEPS,
            },
        );
    }
    let mut steps = Vec::with_capacity(actual_steps);
    for _ in 0..actual_steps {
        steps.push(read_compensation_step(reader)?);
    }
    Ok(steps)
}
