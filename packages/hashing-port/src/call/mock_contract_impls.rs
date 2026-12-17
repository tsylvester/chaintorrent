//! Closed check/expectation projections, secret-free `Debug` and `Display` implementations, and shared helper
//! constructors for [`super::run_hashing_producer_contract`] and [`super::run_hashing_consumer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt::{Debug, Display, Formatter};
use std::sync::Arc;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
    PlaintextRootDisclosureMode, VERIFICATION_SECRET_BYTE_LENGTH,
};

use crate::declaration::{
    HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingMemberDeclaration, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    MAX_HASHING_DOMAIN_TAG_BYTES,
};
use crate::port::SharedHashingPort;

use super::interface::{HashingCallDeps, HashingCallMember};
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
    HashingConsumerRegressionExpectation, HashingProducerContractCheck,
    HashingProducerContractDeps, HashingProducerContractError,
};

impl HashingProducerContractCheck {
    /// Complete ordered list of all closed [`HashingProducerContractCheck`] variants in ascending `Ord` and `wire_code`
    /// (`1_u8..=4_u8`) order.
    pub const ALL: [Self; 4] = [
        Self::OutputDescriptorMatchesComputed,
        Self::MerkleOutputReceiptConformance,
        Self::SingleFamilyOutputReceiptConformance,
        Self::NoAcceptedOperationCovered,
    ];

    /// Returns the distinct canonical snake-case spelling for this producer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutputDescriptorMatchesComputed => "output_descriptor_matches_computed",
            Self::MerkleOutputReceiptConformance => "merkle_output_receipt_conformance",
            Self::SingleFamilyOutputReceiptConformance => {
                "single_family_output_receipt_conformance"
            }
            Self::NoAcceptedOperationCovered => "no_accepted_operation_covered",
        }
    }

    /// Returns the distinct nonzero `u8` discriminant (`1_u8..=4_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OutputDescriptorMatchesComputed => 1_u8,
            Self::MerkleOutputReceiptConformance => 2_u8,
            Self::SingleFamilyOutputReceiptConformance => 3_u8,
            Self::NoAcceptedOperationCovered => 4_u8,
        }
    }
}

impl HashingConsumerContractCheck {
    /// Complete ordered list of all closed [`HashingConsumerContractCheck`] variants in ascending `Ord` and `wire_code`
    /// (`1_u8..=6_u8`) order.
    pub const ALL: [Self; 6] = [
        Self::AcceptedFormCombinationSucceeds,
        Self::UnacceptedDescriptorVariantRefused,
        Self::DeclaredBoundaryAcceptanceAndRefusal,
        Self::MalformedOrInvalidValueRefused,
        Self::SingleUseInputsRecoveredOnRefusal,
        Self::ZeroConsumerCasesExecuted,
    ];

    /// Returns the distinct canonical snake-case spelling for this consumer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormCombinationSucceeds => "accepted_form_combination_succeeds",
            Self::UnacceptedDescriptorVariantRefused => "unaccepted_descriptor_variant_refused",
            Self::DeclaredBoundaryAcceptanceAndRefusal => {
                "declared_boundary_acceptance_and_refusal"
            }
            Self::MalformedOrInvalidValueRefused => "malformed_or_invalid_value_refused",
            Self::SingleUseInputsRecoveredOnRefusal => "single_use_inputs_recovered_on_refusal",
            Self::ZeroConsumerCasesExecuted => "zero_consumer_cases_executed",
        }
    }

    /// Returns the distinct nonzero `u8` discriminant (`1_u8..=6_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcceptedFormCombinationSucceeds => 1_u8,
            Self::UnacceptedDescriptorVariantRefused => 2_u8,
            Self::DeclaredBoundaryAcceptanceAndRefusal => 3_u8,
            Self::MalformedOrInvalidValueRefused => 4_u8,
            Self::SingleUseInputsRecoveredOnRefusal => 5_u8,
            Self::ZeroConsumerCasesExecuted => 6_u8,
        }
    }
}

impl HashingConsumerRegressionExpectation {
    /// Complete ordered list of all closed [`HashingConsumerRegressionExpectation`] variants in ascending `Ord` and
    /// `wire_code` (`1_u8..=2_u8`) order.
    pub const ALL: [Self; 2] = [Self::Succeeds, Self::FailsWithValueRefusal];

    /// Returns the distinct canonical snake-case spelling for this regression expectation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Succeeds => "succeeds",
            Self::FailsWithValueRefusal => "fails_with_value_refusal",
        }
    }

    /// Returns the distinct nonzero `u8` discriminant (`1_u8..=2_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Succeeds => 1_u8,
            Self::FailsWithValueRefusal => 2_u8,
        }
    }
}

impl Debug for HashingProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingProducerContractDeps")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for HashingConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingConsumerContractDeps")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Display for HashingProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "hashing_producer_contract_error(check={}, operation={}, detail={})",
            self.failed_check.name(),
            self.operation.name(),
            self.detail
        )
    }
}

impl std::error::Error for HashingProducerContractError {}

impl Display for HashingConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "hashing_consumer_contract_error(check={}, operation={}, detail={})",
            self.failed_check.name(),
            self.operation.name(),
            self.detail
        )
    }
}

impl std::error::Error for HashingConsumerContractError {}

#[derive(Clone, Copy, Debug)]
pub(super) struct AcceptedMerkleProfile {
    pub(super) target_root_form: MerkleRootForm,
    pub(super) byte_input_role: HashingByteInputRole,
    pub(super) codec_kind: MerkleCodecKind,
    pub(super) needs_verification_secret: bool,
    pub(super) supports_streaming: bool,
}

pub(super) fn build_single_member_call_deps(
    declaration: &HashingMemberDeclaration,
    port: &SharedHashingPort,
) -> HashingCallDeps {
    HashingCallDeps {
        members: BTreeMap::from([(
            declaration.identifier(),
            HashingCallMember {
                declaration: declaration.clone(),
                port: Arc::clone(port),
            },
        )]),
    }
}

pub(super) fn enumerate_accepted_merkle_profiles(
    decl: &HashingMemberDeclaration,
) -> Vec<AcceptedMerkleProfile> {
    let scheme_id = decl.commitment_scheme_id();
    let mut profiles = Vec::new();
    for &codec_kind in decl.accepted_codec_kinds() {
        if scheme_id == CommitmentSchemeId::CtMerkle512_4kV1
            && decl
                .accepted_object_roles()
                .contains(&MerkleObjectRole::Plaintext)
            && decl
                .accepted_disclosure_modes()
                .contains(&PlaintextRootDisclosureMode::Public)
            && decl
                .accepted_byte_input_roles()
                .contains(&HashingByteInputRole::AsServedPlaintext)
        {
            profiles.push(AcceptedMerkleProfile {
                target_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
                byte_input_role: HashingByteInputRole::AsServedPlaintext,
                codec_kind,
                needs_verification_secret: false,
                supports_streaming: true,
            });
        }
        if decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::Plaintext)
            && decl
                .accepted_disclosure_modes()
                .contains(&PlaintextRootDisclosureMode::Keyed)
            && decl
                .accepted_byte_input_roles()
                .contains(&HashingByteInputRole::AsServedPlaintext)
            && decl.cross_slot_relations().contains(
                &HashingCrossSlotRelation::KeyedPlaintextRequiresMatchingVerificationSecret,
            )
            && decl.max_secret_input_bytes() >= VERIFICATION_SECRET_BYTE_LENGTH
        {
            profiles.push(AcceptedMerkleProfile {
                target_root_form: MerkleRootForm::PlaintextKeyed {
                    scheme_id,
                    codec_kind,
                },
                byte_input_role: HashingByteInputRole::AsServedPlaintext,
                codec_kind,
                needs_verification_secret: true,
                supports_streaming: true,
            });
        }
        if decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::Plaintext)
            && decl
                .accepted_disclosure_modes()
                .contains(&PlaintextRootDisclosureMode::Absent)
            && decl
                .accepted_byte_input_roles()
                .contains(&HashingByteInputRole::AsServedPlaintext)
        {
            profiles.push(AcceptedMerkleProfile {
                target_root_form: MerkleRootForm::PlaintextAbsent { codec_kind },
                byte_input_role: HashingByteInputRole::AsServedPlaintext,
                codec_kind,
                needs_verification_secret: false,
                supports_streaming: false,
            });
        }
        if decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::Ciphertext)
            && decl
                .accepted_byte_input_roles()
                .contains(&HashingByteInputRole::EncryptedPayload)
        {
            profiles.push(AcceptedMerkleProfile {
                target_root_form: MerkleRootForm::Ciphertext {
                    scheme_id,
                    codec_kind,
                },
                byte_input_role: HashingByteInputRole::EncryptedPayload,
                codec_kind,
                needs_verification_secret: false,
                supports_streaming: true,
            });
        }
        if decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::Sidecar)
            && decl
                .accepted_byte_input_roles()
                .contains(&HashingByteInputRole::HeaderSidecar)
        {
            profiles.push(AcceptedMerkleProfile {
                target_root_form: MerkleRootForm::Sidecar {
                    scheme_id,
                    codec_kind,
                },
                byte_input_role: HashingByteInputRole::HeaderSidecar,
                codec_kind,
                needs_verification_secret: false,
                supports_streaming: true,
            });
        }
        if scheme_id == CommitmentSchemeId::CtMerkle512_4kV1
            && decl
                .accepted_object_roles()
                .contains(&MerkleObjectRole::ClaimSet)
            && decl
                .accepted_byte_input_roles()
                .contains(&HashingByteInputRole::ClaimSetTranscript)
        {
            profiles.push(AcceptedMerkleProfile {
                target_root_form: MerkleRootForm::ClaimSet { codec_kind },
                byte_input_role: HashingByteInputRole::ClaimSetTranscript,
                codec_kind,
                needs_verification_secret: false,
                supports_streaming: false,
            });
        }
    }
    profiles
}

pub(super) fn build_leaf_aligned_slice_range_product(
    scheme_id: CommitmentSchemeId,
    total_byte_length: u64,
    max_slice_bytes: u32,
    selector: u64,
) -> HashingSliceRangeProduct {
    let form = HashingSliceRangeForm { max_slice_bytes };
    if total_byte_length == 0 {
        return HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form,
            view: HashingSliceRangeView {
                slice_start: 0,
                slice_byte_length: 0,
            },
        })
        .expect("0-byte leaf-aligned slice range valid");
    }
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf width fits u64");
    let total_leaves = scheme_id.total_leaf_count(total_byte_length);
    let first_leaf = selector % total_leaves;
    let slice_start = first_leaf * leaf_u64;
    let max_leaves_by_budget = (u64::from(max_slice_bytes) / leaf_u64).max(1);
    let max_span = (total_leaves - first_leaf).min(max_leaves_by_budget);
    let span_leaves = ((selector / total_leaves) % max_span) + 1;
    let raw_end = ((first_leaf + span_leaves) * leaf_u64).min(total_byte_length);
    let end = if raw_end - slice_start <= u64::from(max_slice_bytes) {
        raw_end
    } else {
        ((first_leaf + 1) * leaf_u64)
            .min(total_byte_length)
            .min(slice_start + u64::from(max_slice_bytes))
    };
    let slice_byte_length = u32::try_from(end - slice_start).expect("slice len fits u32");
    HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
        form,
        view: HashingSliceRangeView {
            slice_start,
            slice_byte_length,
        },
    })
    .expect("in-bounds leaf-aligned slice range valid")
}

pub(super) fn build_domain_tag_for_mode(
    mode: HashingCustomizationMode,
    max_domain_tag_bytes: usize,
) -> HashingDomainTag {
    let tag_bytes = match mode {
        HashingCustomizationMode::Uncustomized => Vec::new(),
        HashingCustomizationMode::DomainSeparated => {
            let cap = max_domain_tag_bytes.clamp(1, MAX_HASHING_DOMAIN_TAG_BYTES);
            let base = b"chaintorrent.contract.v1";
            base[..base.len().min(cap)].to_vec()
        }
    };
    HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: mode,
        tag_bytes,
    })
    .expect("contract domain tag satisfies declaration ceiling")
}
