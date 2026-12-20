//! Closed lifecycle-state spellings and wire codes, [`SidecarStageAcceptedForms::inherited_slot_bindings`], and secret-free `Display` / `std::error::Error` implementations for [`SidecarStageCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use crate::declaration::SidecarOutputFieldInheritance;

use super::interface::{
    SidecarParameterSetLifecycleState, SidecarStageAcceptedForms, SidecarStageCompositionRefusal,
    SidecarUnmetDeclarationConstraint, SidecarUnmetInnerCapability,
};

impl SidecarParameterSetLifecycleState {
    /// Complete ordered array of all three closed [`SidecarParameterSetLifecycleState`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::Unregistered,
        Self::Live,
        Self::RetiredZeroLiveEntitlements,
    ];

    /// Canonical lowercase snake-case lifecycle-state spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unregistered => "unregistered",
            Self::Live => "live",
            Self::RetiredZeroLiveEntitlements => "retired_zero_live_entitlements",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=3_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unregistered => 1_u8,
            Self::Live => 2_u8,
            Self::RetiredZeroLiveEntitlements => 3_u8,
        }
    }
}

impl SidecarStageAcceptedForms {
    /// Returns the static output-to-input slot inheritance table for `self.output_form` without reading runtime payload values.
    #[must_use]
    pub const fn inherited_slot_bindings(&self) -> &'static [SidecarOutputFieldInheritance] {
        self.output_form.inherited_slot_bindings()
    }
}

fn write_unmet_constraint(
    f: &mut Formatter<'_>,
    unmet: SidecarUnmetDeclarationConstraint,
) -> FmtResult {
    match unmet {
        SidecarUnmetDeclarationConstraint::Operation(op) => {
            write!(f, "operation {}", op.name())
        }
        SidecarUnmetDeclarationConstraint::CredentialForm(cf) => {
            write!(f, "credential_form {}", cf.name())
        }
        SidecarUnmetDeclarationConstraint::WrapSuite(suite) => {
            write!(f, "wrap_suite {}", suite.name())
        }
        SidecarUnmetDeclarationConstraint::CounterLayout(layout) => {
            write!(f, "counter_layout {}", layout.name())
        }
        SidecarUnmetDeclarationConstraint::CommitmentScheme(scheme) => {
            write!(f, "commitment_scheme {}", scheme.name())
        }
        SidecarUnmetDeclarationConstraint::PlaintextDisclosure(mode) => {
            write!(f, "plaintext_disclosure {}", mode.name())
        }
        SidecarUnmetDeclarationConstraint::AuthorityPosture(posture) => {
            write!(f, "authority_posture {}", posture.name())
        }
        SidecarUnmetDeclarationConstraint::HashCardForm(form) => {
            write!(f, "hash_card_form {}", form.name())
        }
        SidecarUnmetDeclarationConstraint::ReleaseSetForm(form) => {
            write!(f, "release_set_form {}", form.name())
        }
        SidecarUnmetDeclarationConstraint::MerkleCodec(codec) => {
            write!(f, "merkle_codec {}", codec.name())
        }
        SidecarUnmetDeclarationConstraint::GeometryWireEncoding(enc) => {
            write!(f, "geometry_wire_encoding {}", enc.name())
        }
        SidecarUnmetDeclarationConstraint::ExtentWireWidth(width) => {
            write!(f, "extent_wire_width {}", width.name())
        }
        SidecarUnmetDeclarationConstraint::SwarmLocatorKind(kind) => {
            write!(f, "swarm_locator_kind {}", kind.name())
        }
        SidecarUnmetDeclarationConstraint::CrossSlotRelation(rel) => {
            write!(f, "cross_slot_relation {}", rel.name())
        }
    }
}

fn write_unmet_inner_capability(
    f: &mut Formatter<'_>,
    unmet: SidecarUnmetInnerCapability,
) -> FmtResult {
    match unmet {
        SidecarUnmetInnerCapability::RequiredFamily(family) => {
            write!(f, "required_inner_family {}", family.name())
        }
        SidecarUnmetInnerCapability::KemConstruction(kem) => {
            write!(f, "kem_construction {}", kem.name())
        }
        SidecarUnmetInnerCapability::WrappingKdf(kdf) => {
            write!(f, "wrapping_kdf {}", kdf.name())
        }
        SidecarUnmetInnerCapability::PayloadCipher(cipher) => {
            write!(f, "payload_cipher {}", cipher.name())
        }
    }
}

impl Display for SidecarStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Declaration(err) => write!(f, "sidecar stage declaration refusal: {err}"),
            Self::PieceGeometry(err) => write!(f, "sidecar stage piece geometry refusal: {err}"),
            Self::UnacceptedMemberConstraint { member, unmet } => {
                write!(f, "member {} does not accept ", member.name())?;
                write_unmet_constraint(f, *unmet)
            }
            Self::UnsupportedInnerCapability { member, unmet } => {
                write!(f, "member {} lacks inner capability ", member.name())?;
                write_unmet_inner_capability(f, *unmet)
            }
            Self::ParameterSetRosterCountOutOfBounds {
                actual_sets,
                max_sets,
            } => write!(
                f,
                "parameter-set roster count {actual_sets} is outside 1..={max_sets}"
            ),
            Self::ZeroLiveParameterSetsInRoster => {
                write!(f, "parameter-set roster contains zero live parameter sets")
            }
            Self::ParameterSetSlotOrdinalOutOfRange {
                slot_ordinal,
                max_sets,
            } => write!(
                f,
                "parameter-set slot ordinal {slot_ordinal} is outside 0..{max_sets}"
            ),
            Self::DuplicateParameterSetSlotOrdinal { slot_ordinal } => write!(
                f,
                "duplicate parameter-set slot ordinal {slot_ordinal} in roster"
            ),
            Self::UnregisteredParameterSetInRoster { slot_ordinal } => write!(
                f,
                "unregistered parameter-set slot ordinal {slot_ordinal} in roster"
            ),
            Self::RetiredParameterSetRetainsLiveEntitlements { slot_ordinal } => write!(
                f,
                "retired parameter-set slot ordinal {slot_ordinal} still retains live entitlements"
            ),
            Self::DisallowedLiveSlotOptionH1Suite {
                slot_ordinal,
                credential_form,
                wrap_suite,
            } => write!(
                f,
                "parameter-set slot ordinal {slot_ordinal} pairs disallowed Option H1 wrap_suite {} with credential_form {}",
                wrap_suite.name(),
                credential_form.name()
            ),
            Self::LiveSlotIncompatibleWithDeploymentCommitment {
                slot_ordinal,
                credential_form,
                deployment_commitment_scheme,
            } => write!(
                f,
                "live parameter-set slot ordinal {slot_ordinal} with credential_form {} is incompatible with deployment commitment_scheme {}",
                credential_form.name(),
                deployment_commitment_scheme.name()
            ),
            Self::MissingLiveParameterSetSidecarCoverage {
                uncovered_live_slot_ordinal,
            } => write!(
                f,
                "live parameter-set slot ordinal {uncovered_live_slot_ordinal} lacks header-sidecar coverage"
            ),
            Self::NonLiveOrUnknownCoveredParameterSetSlot { slot_ordinal } => write!(
                f,
                "covered sidecar slot ordinal {slot_ordinal} is unknown or not live"
            ),
            Self::TargetParameterSetNotLiveOrMismatched {
                target_slot_ordinal,
            } => write!(
                f,
                "target parameter-set slot ordinal {target_slot_ordinal} is not live or mismatches planned credential_form and wrap_suite"
            ),
            Self::PlannedExtentExceedsUint64WireWidth { total_extent_bytes } => write!(
                f,
                "planned total_extent_bytes {total_extent_bytes} exceeds uint64 wire width"
            ),
            Self::TargetGroupIndexPresenceMismatch {
                operation,
                has_target_group_index,
            } => write!(
                f,
                "operation {} rejects target_group_index presence={has_target_group_index}",
                operation.name()
            ),
            Self::PlannedGroupCountExceedsMemberCeiling {
                planned_groups,
                member_max_groups,
            } => write!(
                f,
                "planned group_count {planned_groups} exceeds member max_groups_per_build {member_max_groups}"
            ),
            Self::PlannedSidecarObjectExceedsByteCeiling {
                planned_groups,
                min_canonical_bytes,
                max_object_bytes,
            } => match min_canonical_bytes {
                Some(bytes) => write!(
                    f,
                    "planned {planned_groups}-group sidecar canonical byte floor {bytes} exceeds max_object_bytes {max_object_bytes}"
                ),
                None => write!(
                    f,
                    "planned {planned_groups}-group sidecar canonical byte sizing overflowed above max_object_bytes {max_object_bytes}"
                ),
            },
            Self::PlannedSidecarOutboardExceedsByteCeiling {
                planned_groups,
                min_outboard_bytes,
                max_outboard_bytes,
            } => match min_outboard_bytes {
                Some(bytes) => write!(
                    f,
                    "planned {planned_groups}-group sidecar outboard byte floor {bytes} exceeds max_outboard_bytes {max_outboard_bytes}"
                ),
                None => write!(
                    f,
                    "planned {planned_groups}-group sidecar outboard byte sizing overflowed max_outboard_bytes {max_outboard_bytes}"
                ),
            },
        }
    }
}

impl Error for SidecarStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::UnacceptedMemberConstraint { .. }
            | Self::UnsupportedInnerCapability { .. }
            | Self::ParameterSetRosterCountOutOfBounds { .. }
            | Self::ZeroLiveParameterSetsInRoster
            | Self::ParameterSetSlotOrdinalOutOfRange { .. }
            | Self::DuplicateParameterSetSlotOrdinal { .. }
            | Self::UnregisteredParameterSetInRoster { .. }
            | Self::RetiredParameterSetRetainsLiveEntitlements { .. }
            | Self::DisallowedLiveSlotOptionH1Suite { .. }
            | Self::LiveSlotIncompatibleWithDeploymentCommitment { .. }
            | Self::MissingLiveParameterSetSidecarCoverage { .. }
            | Self::NonLiveOrUnknownCoveredParameterSetSlot { .. }
            | Self::TargetParameterSetNotLiveOrMismatched { .. }
            | Self::PlannedExtentExceedsUint64WireWidth { .. }
            | Self::TargetGroupIndexPresenceMismatch { .. }
            | Self::PlannedGroupCountExceedsMemberCeiling { .. }
            | Self::PlannedSidecarObjectExceedsByteCeiling { .. }
            | Self::PlannedSidecarOutboardExceedsByteCeiling { .. } => None,
        }
    }
}
