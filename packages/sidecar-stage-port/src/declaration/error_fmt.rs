//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`SidecarStageDeclarationError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::SidecarStageDeclarationError;

impl Display for SidecarStageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DerivationContext(err) => write!(f, "derivation context failure: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper failure: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper failure: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity failure: {err}"),
            Self::PieceGeometry(err) => write!(f, "piece geometry failure: {err}"),
            Self::MerkleCommitment(err) => write!(f, "merkle commitment failure: {err}"),
            Self::SwarmLocators(err) => write!(f, "swarm locators failure: {err}"),
            Self::CredentialForms(err) => write!(f, "credential forms failure: {err}"),
            Self::CapsuleAndKeyForms(err) => write!(f, "capsule and key forms failure: {err}"),
            Self::CompatibilitySuite(err) => write!(f, "compatibility suite failure: {err}"),
            Self::UnknownMemberIdentifierName { unrecognized_name } => {
                write!(
                    f,
                    "unknown sidecar stage member identifier name: {unrecognized_name}"
                )
            }
            Self::UnknownMemberIdentifierWireCode { wire_code } => {
                write!(
                    f,
                    "unknown sidecar stage member identifier wire code: {wire_code}"
                )
            }
            Self::UnknownEncodingVersionName { unrecognized_name } => {
                write!(
                    f,
                    "unknown sidecar object encoding version name: {unrecognized_name}"
                )
            }
            Self::EmptyCanonicalEncoding => {
                f.write_str("sidecar boundary product carried an empty 0-byte canonical encoding")
            }
            Self::UnsupportedEncodingVersion { wire_tag } => {
                write!(
                    f,
                    "unsupported sidecar object encoding version wire tag: {wire_tag}"
                )
            }
            Self::MalformedCanonicalFrame => {
                f.write_str("malformed u32le-delimited canonical sidecar frame")
            }
            Self::NonCanonicalReencoding => {
                f.write_str("decoded sidecar product re-encoded to non-canonical bytes")
            }
            Self::EmptyAcceptedDeclarationSet { set_field } => write!(
                f,
                "sidecar member declaration set {} must be non-empty",
                set_field.name()
            ),
            Self::MaxGroupsPerBuildOutOfBounds {
                declared_groups,
                max_groups,
            } => write!(
                f,
                "max_groups_per_build {declared_groups} lies outside 1..={max_groups}"
            ),
            Self::DeclarationAdmitsDisallowedOptionH1Combination {
                credential_form,
                wrap_suite,
            } => write!(
                f,
                "declaration credential form {} is incompatible with declared wrap suite {}",
                credential_form.name(),
                wrap_suite.name()
            ),
            Self::InvalidWrapContextRole {
                expected_role,
                actual_role,
            } => write!(
                f,
                "derivation context role {} disagrees with required role {}",
                actual_role.name(),
                expected_role.name()
            ),
            Self::PublisherCapsuleDerivationForbiddenUnderEscrow => f.write_str(
                "deterministic publisher capsule derivation is forbidden under first_finder_escrow",
            ),
            Self::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
                actual_scope,
                actual_mode,
            } => write!(
                f,
                "first_finder_escrow requires asset_scope and public disclosure, got {} and {}",
                actual_scope.name(),
                actual_mode.name()
            ),
            Self::ConfidentialDisclosureRequiresLatticeCapability {
                disclosure_mode,
                capability_choice,
            } => write!(
                f,
                "confidential disclosure mode {} requires lattice capability, got {}",
                disclosure_mode.name(),
                capability_choice.name()
            ),
            Self::DisallowedOptionH1WrapSuite {
                credential_form,
                wrap_suite,
            } => write!(
                f,
                "wrap suite {} violates Option H1 capability bounds for credential form {}",
                wrap_suite.name(),
                credential_form.name()
            ),
            Self::DisallowedCommitmentSchemeForCapability {
                scheme_id,
                capability_choice,
            } => write!(
                f,
                "commitment scheme {} violates Option H1 bounds for capability {}",
                scheme_id.name(),
                capability_choice.name()
            ),
            Self::OperationKindMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "stage plan operation {} disagreed with input form operation {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::InputSlotDescriptorDisagreement {
                left_slot,
                right_slot,
            } => write!(
                f,
                "input slot descriptors {} and {} disagreed on a shared closed property",
                left_slot.name(),
                right_slot.name()
            ),
            Self::KeyedVerificationReceiptFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "keyed verification entry form {} disagreed with expected form {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::ZeroKeyedVerificationWrappedMask => {
                f.write_str("keyed verification entry carried an all-zero 32-byte wrapped mask")
            }
            Self::KeyedVerificationParameterSetDisagreement => f.write_str(
                "keyed verification entry parameter_set_digest disagreed with capsule or header",
            ),
            Self::KeyedVerificationPresenceDisagreement {
                disclosure_mode,
                has_keyed_entry,
            } => write!(
                f,
                "keyed verification entry presence {has_keyed_entry} disagreed with disclosure mode {}",
                disclosure_mode.name()
            ),
            Self::GroupEntryCountExceedsBuildCeiling {
                actual_entries,
                max_entries,
            } => write!(
                f,
                "sidecar group entry count {actual_entries} exceeds ceiling {max_entries}"
            ),
            Self::GroupEntryCountDisagreesWithGeometry {
                expected_groups,
                actual_entries,
            } => write!(
                f,
                "sidecar group entry count {actual_entries} disagreed with geometry group_count {expected_groups}"
            ),
            Self::NonContiguousOrMismatchedGroupEntry {
                expected_group_index,
                actual_group_index,
            } => write!(
                f,
                "sidecar entry at slot {expected_group_index} carried non-contiguous group_index {actual_group_index}"
            ),
            Self::EntryBindingDisagreesWithSidecarHeader { group_index } => write!(
                f,
                "sidecar entry at group_index {group_index} disagreed with sidecar header bindings"
            ),
            Self::SidecarCanonicalByteLengthOverflow => {
                f.write_str("checked canonical sidecar byte-length calculation overflowed")
            }
            Self::SidecarCanonicalBytesExceedCeiling {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "canonical sidecar byte length {actual_bytes} exceeded ceiling {max_bytes}"
            ),
            Self::OutboardRootOrLengthDisagreement {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "sidecar outboard root or byte length ({actual_bytes} vs expected {expected_bytes}) disagreed"
            ),
            Self::BundleReceiptFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "header sidecar bundle form ({:?}) disagreed with accepted form ({:?})",
                actual_form.entry_form.name(),
                expected_form.entry_form.name()
            ),
            Self::GateReceiptFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "validated sidecar gate form ({:?}) disagreed with accepted form ({:?})",
                actual_form.entry_form.name(),
                expected_form.entry_form.name()
            ),
            Self::ValidationPhaseInvariantFailed { phase } => write!(
                f,
                "pre-decapsulation sidecar validation failed in phase {}",
                phase.name()
            ),
        }
    }
}

impl Error for SidecarStageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DerivationContext(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::SwarmLocators(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::CapsuleAndKeyForms(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
            Self::UnknownMemberIdentifierName { .. }
            | Self::UnknownMemberIdentifierWireCode { .. }
            | Self::UnknownEncodingVersionName { .. }
            | Self::EmptyCanonicalEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::MalformedCanonicalFrame
            | Self::NonCanonicalReencoding
            | Self::EmptyAcceptedDeclarationSet { .. }
            | Self::MaxGroupsPerBuildOutOfBounds { .. }
            | Self::DeclarationAdmitsDisallowedOptionH1Combination { .. }
            | Self::InvalidWrapContextRole { .. }
            | Self::PublisherCapsuleDerivationForbiddenUnderEscrow
            | Self::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure { .. }
            | Self::ConfidentialDisclosureRequiresLatticeCapability { .. }
            | Self::DisallowedOptionH1WrapSuite { .. }
            | Self::DisallowedCommitmentSchemeForCapability { .. }
            | Self::OperationKindMismatch { .. }
            | Self::InputSlotDescriptorDisagreement { .. }
            | Self::KeyedVerificationReceiptFormDisagreement { .. }
            | Self::ZeroKeyedVerificationWrappedMask
            | Self::KeyedVerificationParameterSetDisagreement
            | Self::KeyedVerificationPresenceDisagreement { .. }
            | Self::GroupEntryCountExceedsBuildCeiling { .. }
            | Self::GroupEntryCountDisagreesWithGeometry { .. }
            | Self::NonContiguousOrMismatchedGroupEntry { .. }
            | Self::EntryBindingDisagreesWithSidecarHeader { .. }
            | Self::SidecarCanonicalByteLengthOverflow
            | Self::SidecarCanonicalBytesExceedCeiling { .. }
            | Self::OutboardRootOrLengthDisagreement { .. }
            | Self::BundleReceiptFormDisagreement { .. }
            | Self::GateReceiptFormDisagreement { .. }
            | Self::ValidationPhaseInvariantFailed { .. } => None,
        }
    }
}
