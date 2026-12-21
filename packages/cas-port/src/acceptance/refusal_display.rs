//! Secret-free `Display` and `std::error::Error` implementations for [`CasCompositionRefusal`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
    PlaintextRootDisclosureMode,
};

use crate::declaration::CasRootFormDescriptor;

use super::interface::CasCompositionRefusal;

const fn option_scheme_name(scheme_id: Option<CommitmentSchemeId>) -> &'static str {
    match scheme_id {
        Some(id) => id.name(),
        None => "none",
    }
}

const fn option_disclosure_name(
    disclosure_mode: Option<PlaintextRootDisclosureMode>,
) -> &'static str {
    match disclosure_mode {
        Some(mode) => mode.name(),
        None => "none",
    }
}

fn write_cas_root_form(
    f: &mut Formatter<'_>,
    root_form: CasRootFormDescriptor,
) -> std::fmt::Result {
    write!(
        f,
        "{}:{}:{}:{}",
        root_form.scheme_id().name(),
        root_form.object_role().name(),
        root_form.disclosure_mode().name(),
        root_form.codec_kind().name()
    )
}

fn write_merkle_root_form(f: &mut Formatter<'_>, form: MerkleRootForm) -> std::fmt::Result {
    write!(
        f,
        "scheme={} role={} disclosure={} codec={}",
        option_scheme_name(form.scheme_id()),
        form.role().name(),
        option_disclosure_name(form.disclosure_mode()),
        form.codec_kind().name()
    )
}

fn write_merkle_outboard_form(f: &mut Formatter<'_>, form: MerkleOutboardForm) -> std::fmt::Result {
    write!(
        f,
        "scheme={} role={} disclosure={} codec={}",
        form.scheme_id().name(),
        form.role().name(),
        option_disclosure_name(form.disclosure_mode()),
        form.codec_kind().name()
    )
}

fn write_merkle_verified_slice_form(
    f: &mut Formatter<'_>,
    form: MerkleVerifiedSliceForm,
) -> std::fmt::Result {
    write!(
        f,
        "scheme={} role={} disclosure={} codec={}",
        form.scheme_id().name(),
        form.role().name(),
        option_disclosure_name(form.disclosure_mode()),
        form.codec_kind().name()
    )
}

impl Display for CasCompositionRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::SymlinkPolicyViolation { requested_policy } => write!(
                formatter,
                "plaintext CAS refused symlink policy {}",
                requested_policy.name()
            ),
            Self::CiphertextStoreCoupling {
                requested_isolation,
            } => write!(
                formatter,
                "plaintext CAS refused ciphertext isolation policy {}",
                requested_isolation.name()
            ),
            Self::HitRequiresRemoteOrAuthorization { requested_boundary } => write!(
                formatter,
                "plaintext CAS refused local hit access boundary {}",
                requested_boundary.name()
            ),
            Self::UnacceptedQuotaMode { requested_mode } => write!(
                formatter,
                "CAS member declaration does not accept quota mode {}",
                requested_mode.name()
            ),
            Self::UnacceptedEvictionForm { requested_form } => write!(
                formatter,
                "CAS member declaration does not accept eviction form {}",
                requested_form.name()
            ),
            Self::ZeroDeclaredTarballByteCeiling => {
                write!(
                    formatter,
                    "declared CAS stage tarball byte ceiling must be positive"
                )
            }
            Self::DeclaredTarballCeilingExceedsProtocolMaximum {
                declared_bytes,
                protocol_max_bytes,
            } => write!(
                formatter,
                "declared CAS stage tarball ceiling {declared_bytes} exceeds protocol maximum {protocol_max_bytes}"
            ),
            Self::DeclaredTarballCeilingExceedsMemberLimit {
                declared_limit,
                member_limit,
            } => write!(
                formatter,
                "declared CAS stage tarball ceiling {} exceeds member limit {}",
                declared_limit.get(),
                member_limit.get()
            ),
            Self::BoundedQuotaBelowTarballCeiling {
                quota_bytes,
                tarball_ceiling,
            } => write!(
                formatter,
                "bounded plaintext CAS quota {} bytes is below effective tarball ceiling {} bytes",
                quota_bytes.get(),
                tarball_ceiling.get()
            ),
            Self::ReadOnlyOperationRequestsFinality {
                operation,
                requested_finality,
            } => write!(
                formatter,
                "read-only CAS operation {} must not request finality mode {}",
                operation.name(),
                requested_finality.name()
            ),
            Self::ReadOnlyOperationWiresSagaHandlers {
                operation,
                finalizer_wired,
                compensation_wired,
            } => write!(
                formatter,
                "read-only CAS operation {} must not wire saga handlers (finalizer_wired={finalizer_wired}, compensation_wired={compensation_wired})",
                operation.name()
            ),
            Self::MissingIrreversibleFinalityMode { operation } => write!(
                formatter,
                "irreversible CAS operation {} requires an explicit finality mode",
                operation.name()
            ),
            Self::TerminalFinalityForbidden {
                operation,
                requested_finality,
            } => write!(
                formatter,
                "CAS operation {} forbids finality mode {}",
                operation.name(),
                requested_finality.name()
            ),
            Self::UnacceptedOperationFinalityMode {
                operation,
                requested_finality,
            } => write!(
                formatter,
                "CAS operation {} does not admit finality mode {}",
                operation.name(),
                requested_finality.name()
            ),
            Self::PostEffectRefusalRequiresCompensableStage { operation } => write!(
                formatter,
                "CAS operation {} can refuse after its own effect and requires compensable finality",
                operation.name()
            ),
            Self::CompensableStageMissingSagaWiring {
                operation,
                finalizer_wired,
                compensation_wired,
            } => write!(
                formatter,
                "compensable CAS operation {} requires both finalizer and compensation wiring (finalizer_wired={finalizer_wired}, compensation_wired={compensation_wired})",
                operation.name()
            ),
            Self::ResumableStageWiresCompensableHandlers {
                operation,
                finalizer_wired,
                compensation_wired,
            } => write!(
                formatter,
                "resumable CAS operation {} must not wire compensable saga handlers (finalizer_wired={finalizer_wired}, compensation_wired={compensation_wired})",
                operation.name()
            ),
            Self::UnadmittedCrashRepetition { operation } => write!(
                formatter,
                "CAS operation {} may repeat after crash and requires explicit admit_crash_repetition",
                operation.name()
            ),
            Self::UnacceptedExecutionScope {
                operation,
                requested_scope,
            } => write!(
                formatter,
                "CAS operation {} does not admit execution idempotency scope {}",
                operation.name(),
                requested_scope.name()
            ),
            Self::SecretSingleUseTicketForbidden {
                single_use_form,
                secret_form,
            } => write!(
                formatter,
                "plaintext CAS forbids secret single-use ticket {single_use_form} carrying secret form {secret_form}"
            ),
            Self::SingleUseTicketByteLengthOutOfBounds {
                declared_byte_length,
                min_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "public single-use ticket byte length {declared_byte_length} outside [{min_byte_length}, {max_byte_length}]"
            ),
            Self::UnexpectedInputSlot { operation, slot } => write!(
                formatter,
                "CAS operation {} forbids input slot {}",
                operation.name(),
                slot.name()
            ),
            Self::PublicSingleUseTicketNotAdmittedByMember { single_use_form } => write!(
                formatter,
                "CAS member declaration does not admit public single-use ticket {single_use_form}"
            ),
            Self::MissingRequiredInputSlot { operation, slot } => write!(
                formatter,
                "CAS operation {} requires input slot {}",
                operation.name(),
                slot.name()
            ),
            Self::NonPlaintextPublicCtMerkle512RootForm {
                operation,
                actual_form,
            } => {
                write!(
                    formatter,
                    "CAS operation {} requires CtMerkle512_4kV1 PlaintextPublic root form, received (",
                    operation.name()
                )?;
                write_merkle_root_form(formatter, actual_form)?;
                write!(formatter, ")")
            }
            Self::UnacceptedRootForm {
                operation,
                root_form,
            } => {
                write!(
                    formatter,
                    "CAS operation {} member declaration does not accept root form ",
                    operation.name()
                )?;
                write_cas_root_form(formatter, root_form)
            }
            Self::CommitArtifactSlotCodecOrRoleMismatch {
                root_form,
                outboard_form,
                verified_slice_form,
            } => {
                write!(formatter, "commit_artifact slot mismatch between root ")?;
                write_cas_root_form(formatter, root_form)?;
                write!(formatter, ", outboard (")?;
                write_merkle_outboard_form(formatter, outboard_form)?;
                write!(formatter, "), and verified slice (")?;
                write_merkle_verified_slice_form(formatter, verified_slice_form)?;
                write!(formatter, ")")
            }
            Self::UnacceptedCommitProvenanceKind { provenance_kind } => write!(
                formatter,
                "CAS member declaration does not accept commit provenance kind {}",
                provenance_kind.name()
            ),
            Self::UnacceptedAuthorizedDeploymentIdForm { deployment_id_form } => write!(
                formatter,
                "CAS member declaration does not accept authorized decryption deployment id form {}",
                deployment_id_form.name()
            ),
            Self::InvalidOperationPinForm {
                operation,
                pin_form,
            } => write!(
                formatter,
                "CAS operation {} rejects pin form {}",
                operation.name(),
                pin_form.name()
            ),
            Self::UnacceptedPinForm {
                operation,
                pin_form,
            } => write!(
                formatter,
                "CAS operation {} member declaration does not accept pin form {}",
                operation.name(),
                pin_form.name()
            ),
        }
    }
}

impl Error for CasCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
