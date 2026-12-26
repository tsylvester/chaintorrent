//! Implementations of [`PackageHostCompositionRefusalReason`], [`PackageHostRejectedInputForm`], [`PackageHostCompositionRefusal`], and [`PackageHostUnknownRefusalReasonError`] for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretCustodyClass;

use crate::declaration::{
    AliasEvidencePolicy, NAMESPACE_ID_BYTE_LENGTH, PackageHostInnerSelection, PackageHostInputSlot,
};

use super::interface::{
    PackageHostCompositionRefusal, PackageHostCompositionRefusalReason,
    PackageHostRefusalReasonAdmissionReturn, PackageHostRejectedInputForm,
    PackageHostUnknownRefusalReasonError,
};

impl PackageHostCompositionRefusalReason {
    /// Complete ordered array of all `12` closed [`PackageHostCompositionRefusalReason`] variants in strictly ascending `Ord` and nonzero `tag` (`1_u8..=12_u8`) order.
    pub const ALL: [Self; 12] = [
        Self::NamespaceBindingMismatch,
        Self::InnerCollaboratorSetMismatch,
        Self::DisallowedSingleUseSlotBinding,
        Self::DisallowedIdempotencyKeyScope,
        Self::PreParseCeilingOutsideDeclarationRange,
        Self::PlaintextCommitmentPolicyViolation,
        Self::UnadmittedAliasEvidencePolicy,
        Self::InvalidInputSlotFormDirection,
        Self::LoopbackCeilingMismatch,
        Self::SlotCommitmentSchemeMismatch,
        Self::SlotEvidencePolicyMismatch,
        Self::PackumentAvailabilityMismatch,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal reason so diagnostics render canonical identifiers rather than `Debug` text.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NamespaceBindingMismatch => "namespace_binding_mismatch",
            Self::InnerCollaboratorSetMismatch => "inner_collaborator_set_mismatch",
            Self::DisallowedSingleUseSlotBinding => "disallowed_single_use_slot_binding",
            Self::DisallowedIdempotencyKeyScope => "disallowed_idempotency_key_scope",
            Self::PreParseCeilingOutsideDeclarationRange => {
                "pre_parse_ceiling_outside_declaration_range"
            }
            Self::PlaintextCommitmentPolicyViolation => "plaintext_commitment_policy_violation",
            Self::UnadmittedAliasEvidencePolicy => "unadmitted_alias_evidence_policy",
            Self::InvalidInputSlotFormDirection => "invalid_input_slot_form_direction",
            Self::LoopbackCeilingMismatch => "loopback_ceiling_mismatch",
            Self::SlotCommitmentSchemeMismatch => "slot_commitment_scheme_mismatch",
            Self::SlotEvidencePolicyMismatch => "slot_evidence_policy_mismatch",
            Self::PackumentAvailabilityMismatch => "packument_availability_mismatch",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=12_u8`, reserving `0_u8`) matching strictly ascending declaration order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::NamespaceBindingMismatch => 1_u8,
            Self::InnerCollaboratorSetMismatch => 2_u8,
            Self::DisallowedSingleUseSlotBinding => 3_u8,
            Self::DisallowedIdempotencyKeyScope => 4_u8,
            Self::PreParseCeilingOutsideDeclarationRange => 5_u8,
            Self::PlaintextCommitmentPolicyViolation => 6_u8,
            Self::UnadmittedAliasEvidencePolicy => 7_u8,
            Self::InvalidInputSlotFormDirection => 8_u8,
            Self::LoopbackCeilingMismatch => 9_u8,
            Self::SlotCommitmentSchemeMismatch => 10_u8,
            Self::SlotEvidencePolicyMismatch => 11_u8,
            Self::PackumentAvailabilityMismatch => 12_u8,
        }
    }

    /// Fail-closed boundary spelling admission mapping a canonical snake-case name onto its owning [`PackageHostCompositionRefusalReason`] variant.
    pub fn try_from_name(name: &str) -> PackageHostRefusalReasonAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PackageHostUnknownRefusalReasonError {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for PackageHostCompositionRefusalReason {
    type Error = PackageHostUnknownRefusalReasonError;

    fn try_from(value: &str) -> PackageHostRefusalReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for PackageHostUnknownRefusalReasonError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unrecognized package-host composition refusal reason name: {}",
            self.unrecognized_name
        )
    }
}

impl Error for PackageHostUnknownRefusalReasonError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl PackageHostRejectedInputForm {
    /// Projects this rejected form descriptor onto its owning [`PackageHostInputSlot`].
    #[must_use]
    pub const fn input_slot(self) -> PackageHostInputSlot {
        match self {
            Self::Loopback(_) => PackageHostInputSlot::LoopbackInboundRequest,
            Self::ClientEvidenceAlias(_) => PackageHostInputSlot::AliasLookupQuery,
            Self::PortablePackument(_) => PackageHostInputSlot::PackumentSynthesisInput,
        }
    }

    /// Delegates to the wrapped descriptor's distinct nonzero `u8` `wire_code()`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Loopback(descriptor) => descriptor.wire_code(),
            Self::ClientEvidenceAlias(descriptor) => descriptor.wire_code(),
            Self::PortablePackument(descriptor) => descriptor.wire_code(),
        }
    }
}

impl PackageHostCompositionRefusal {
    /// Maps this composition refusal onto its canonical [`PackageHostCompositionRefusalReason`] identifier.
    #[must_use]
    pub const fn reason(&self) -> PackageHostCompositionRefusalReason {
        match self {
            Self::NamespaceBindingMismatch { .. } => {
                PackageHostCompositionRefusalReason::NamespaceBindingMismatch
            }
            Self::InnerCollaboratorSetMismatch { .. } => {
                PackageHostCompositionRefusalReason::InnerCollaboratorSetMismatch
            }
            Self::DisallowedSingleUseSlotBinding { .. } => {
                PackageHostCompositionRefusalReason::DisallowedSingleUseSlotBinding
            }
            Self::DisallowedIdempotencyKeyScope { .. } => {
                PackageHostCompositionRefusalReason::DisallowedIdempotencyKeyScope
            }
            Self::PreParseCeilingOutsideDeclarationRange { .. } => {
                PackageHostCompositionRefusalReason::PreParseCeilingOutsideDeclarationRange
            }
            Self::PlaintextCommitmentPolicyViolation { .. } => {
                PackageHostCompositionRefusalReason::PlaintextCommitmentPolicyViolation
            }
            Self::UnadmittedAliasEvidencePolicy { .. } => {
                PackageHostCompositionRefusalReason::UnadmittedAliasEvidencePolicy
            }
            Self::InvalidInputSlotFormDirection { .. } => {
                PackageHostCompositionRefusalReason::InvalidInputSlotFormDirection
            }
            Self::LoopbackCeilingMismatch { .. } => {
                PackageHostCompositionRefusalReason::LoopbackCeilingMismatch
            }
            Self::SlotCommitmentSchemeMismatch { .. } => {
                PackageHostCompositionRefusalReason::SlotCommitmentSchemeMismatch
            }
            Self::SlotEvidencePolicyMismatch { .. } => {
                PackageHostCompositionRefusalReason::SlotEvidencePolicyMismatch
            }
            Self::PackumentAvailabilityMismatch { .. } => {
                PackageHostCompositionRefusalReason::PackumentAvailabilityMismatch
            }
        }
    }
}

fn write_hex_bytes32(
    f: &mut Formatter<'_>,
    bytes: &[u8; NAMESPACE_ID_BYTE_LENGTH],
) -> std::fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

fn write_named_set<T: Copy>(
    f: &mut Formatter<'_>,
    items: &BTreeSet<T>,
    name_fn: fn(T) -> &'static str,
) -> std::fmt::Result {
    f.write_str("[")?;
    let mut first = true;
    for &item in items {
        if !first {
            f.write_str(", ")?;
        }
        first = false;
        f.write_str(name_fn(item))?;
    }
    f.write_str("]")
}

impl Display for PackageHostCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let reason_name = self.reason().name();
        match self {
            Self::NamespaceBindingMismatch {
                declared_namespace,
                declared_namespace_id,
                expected_namespace_id,
            } => {
                write!(
                    f,
                    "{reason_name}: declared namespace {} (",
                    declared_namespace.name()
                )?;
                write_hex_bytes32(f, declared_namespace_id)?;
                f.write_str(") does not match expected namespace id ")?;
                write_hex_bytes32(f, expected_namespace_id)
            }
            Self::InnerCollaboratorSetMismatch {
                declared_inner_selections,
                expected_inner_selections,
            } => {
                write!(f, "{reason_name}: declared inner selections ")?;
                write_named_set(
                    f,
                    declared_inner_selections,
                    PackageHostInnerSelection::name,
                )?;
                f.write_str(" do not match expected inner selections ")?;
                write_named_set(
                    f,
                    expected_inner_selections,
                    PackageHostInnerSelection::name,
                )
            }
            Self::DisallowedSingleUseSlotBinding {
                slot,
                offered_form,
                payload_kind,
                secret_custody_class,
            } => {
                let custody_name = secret_custody_class.map_or("none", SecretCustodyClass::name);
                write!(
                    f,
                    "{reason_name}: input slot {} forbids single-use form {offered_form} (payload_kind={}, custody_class={custody_name})",
                    slot.name(),
                    payload_kind.name()
                )
            }
            Self::DisallowedIdempotencyKeyScope { actual_scope } => write!(
                f,
                "{reason_name}: idempotency key scope {} is not admitted for read-only package-host execution",
                actual_scope.name()
            ),
            Self::PreParseCeilingOutsideDeclarationRange {
                requested_ceiling,
                min_declared_ceiling,
                max_declared_ceiling,
            } => write!(
                f,
                "{reason_name}: requested pre-parse ceiling {} bytes lies outside declared range {}..={} bytes",
                requested_ceiling.max_bytes(),
                min_declared_ceiling.max_bytes(),
                max_declared_ceiling.max_bytes()
            ),
            Self::PlaintextCommitmentPolicyViolation {
                disclosure_mode,
                commitment_scheme,
            } => write!(
                f,
                "{reason_name}: disclosure mode {} and commitment scheme {} violate public ct_merkle_512_4k_v1 policy",
                disclosure_mode.name(),
                commitment_scheme.name()
            ),
            Self::UnadmittedAliasEvidencePolicy {
                requested_policy,
                admitted_policies,
            } => {
                write!(
                    f,
                    "{reason_name}: requested evidence policy {} is not in admitted policies ",
                    requested_policy.name()
                )?;
                write_named_set(f, admitted_policies, AliasEvidencePolicy::name)
            }
            Self::InvalidInputSlotFormDirection {
                slot,
                rejected_form,
            } => write!(
                f,
                "{reason_name}: input slot {} received output-direction form descriptor wire_code={}",
                slot.name(),
                rejected_form.wire_code()
            ),
            Self::LoopbackCeilingMismatch {
                plan_ceiling,
                descriptor_ceiling,
            } => write!(
                f,
                "{reason_name}: loopback descriptor pre-parse ceiling {} bytes does not match plan ceiling {} bytes",
                descriptor_ceiling.max_bytes(),
                plan_ceiling.max_bytes()
            ),
            Self::SlotCommitmentSchemeMismatch {
                slot,
                violated_relation,
                expected_scheme,
                actual_scheme,
            } => write!(
                f,
                "{reason_name}: input slot {} violates {} with commitment scheme {} (expected {})",
                slot.name(),
                violated_relation.name(),
                actual_scheme.name(),
                expected_scheme.name()
            ),
            Self::SlotEvidencePolicyMismatch {
                violated_relation,
                plan_policy,
                descriptor_policy,
            } => write!(
                f,
                "{reason_name}: violates {} with descriptor evidence policy {} (expected plan policy {})",
                violated_relation.name(),
                descriptor_policy.name(),
                plan_policy.name()
            ),
            Self::PackumentAvailabilityMismatch {
                violated_relation,
                plan_availability,
                descriptor_availability,
            } => write!(
                f,
                "{reason_name}: violates {} with descriptor availability {} (expected plan availability {})",
                violated_relation.name(),
                descriptor_availability.name(),
                plan_availability.name()
            ),
        }
    }
}

impl Error for PackageHostCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NamespaceBindingMismatch { .. }
            | Self::InnerCollaboratorSetMismatch { .. }
            | Self::DisallowedSingleUseSlotBinding { .. }
            | Self::DisallowedIdempotencyKeyScope { .. }
            | Self::PreParseCeilingOutsideDeclarationRange { .. }
            | Self::PlaintextCommitmentPolicyViolation { .. }
            | Self::UnadmittedAliasEvidencePolicy { .. }
            | Self::InvalidInputSlotFormDirection { .. }
            | Self::LoopbackCeilingMismatch { .. }
            | Self::SlotCommitmentSchemeMismatch { .. }
            | Self::SlotEvidencePolicyMismatch { .. }
            | Self::PackumentAvailabilityMismatch { .. } => None,
        }
    }
}
