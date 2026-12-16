//! Output envelope form projections, slot-inheritance provenance rules, and test-configuration equality for
//! [`HashingOutputForm`] and [`HashingOutput`].

use std::collections::BTreeSet;

use super::interface::{
    HashingFormInheritanceRule, HashingInheritedProperty, HashingInputSlot, HashingOperationKind,
    HashingOutput, HashingOutputForm,
};

impl HashingOutputForm {
    /// Projects the [`HashingOperationKind`] of this output form descriptor.
    #[must_use]
    pub const fn operation_kind(&self) -> HashingOperationKind {
        match self {
            Self::CommitMerkle { .. } => HashingOperationKind::CommitMerkle,
            Self::ExtractVerifiedSlice { .. } => HashingOperationKind::ExtractVerifiedSlice,
            Self::VerifySliceProof { .. } => HashingOperationKind::VerifySliceProof,
            Self::AnswerCustodyChallenge { .. } => HashingOperationKind::AnswerCustodyChallenge,
            Self::AuditCustodyResponse { .. } => HashingOperationKind::AuditCustodyResponse,
            Self::DigestBytes64 { .. } => HashingOperationKind::DigestBytes64,
            Self::ExpandXof { .. } => HashingOperationKind::ExpandXof,
        }
    }

    /// Declares exact input-slot provenance for every output form property inherited from an input slot.
    #[must_use]
    pub fn inherited_properties(&self) -> BTreeSet<HashingFormInheritanceRule> {
        match self {
            Self::ExtractVerifiedSlice { .. } => BTreeSet::from([
                HashingFormInheritanceRule {
                    property: HashingInheritedProperty::ObjectRole,
                    source_slot: HashingInputSlot::Outboard,
                },
                HashingFormInheritanceRule {
                    property: HashingInheritedProperty::CommitmentScheme,
                    source_slot: HashingInputSlot::Outboard,
                },
                HashingFormInheritanceRule {
                    property: HashingInheritedProperty::DisclosureMode,
                    source_slot: HashingInputSlot::Outboard,
                },
                HashingFormInheritanceRule {
                    property: HashingInheritedProperty::CodecKind,
                    source_slot: HashingInputSlot::Outboard,
                },
            ]),
            Self::VerifySliceProof { .. } => BTreeSet::from([
                HashingFormInheritanceRule {
                    property: HashingInheritedProperty::ObjectRole,
                    source_slot: HashingInputSlot::ExpectedRoot,
                },
                HashingFormInheritanceRule {
                    property: HashingInheritedProperty::CommitmentScheme,
                    source_slot: HashingInputSlot::ExpectedRoot,
                },
                HashingFormInheritanceRule {
                    property: HashingInheritedProperty::DisclosureMode,
                    source_slot: HashingInputSlot::ExpectedRoot,
                },
            ]),
            Self::AnswerCustodyChallenge { .. } | Self::AuditCustodyResponse { .. } => {
                BTreeSet::from([HashingFormInheritanceRule {
                    property: HashingInheritedProperty::CommitmentScheme,
                    source_slot: HashingInputSlot::ChallengeRequest,
                }])
            }
            Self::CommitMerkle { .. } | Self::DigestBytes64 { .. } | Self::ExpandXof { .. } => {
                BTreeSet::new()
            }
        }
    }
}

impl HashingOutput {
    /// Projects the closed [`HashingOutputForm`] of the carried output products.
    #[must_use]
    pub fn form(&self) -> HashingOutputForm {
        match self {
            Self::CommitMerkle { root, outboard } => HashingOutputForm::CommitMerkle {
                root: root.form(),
                outboard: outboard
                    .as_ref()
                    .map(protocol_products::merkle_commitment::MerkleOutboardProduct::form),
            },
            Self::ExtractVerifiedSlice { verified_slice } => {
                HashingOutputForm::ExtractVerifiedSlice {
                    verified_slice: verified_slice.form(),
                }
            }
            Self::VerifySliceProof { verified_bytes } => HashingOutputForm::VerifySliceProof {
                verified_bytes: verified_bytes.form(),
            },
            Self::AnswerCustodyChallenge { audit_packet } => {
                HashingOutputForm::AnswerCustodyChallenge {
                    audit_packet: audit_packet.form(),
                }
            }
            Self::AuditCustodyResponse { outcome } => HashingOutputForm::AuditCustodyResponse {
                outcome: outcome.form(),
            },
            Self::DigestBytes64 { digest } => HashingOutputForm::DigestBytes64 {
                digest: digest.form(),
            },
            Self::ExpandXof { xof_output } => HashingOutputForm::ExpandXof {
                xof_output: xof_output.form(),
            },
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingOutput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::CommitMerkle {
                    root: lr,
                    outboard: lo,
                },
                Self::CommitMerkle {
                    root: rr,
                    outboard: ro,
                },
            ) => lr == rr && lo == ro,
            (
                Self::ExtractVerifiedSlice { verified_slice: ls },
                Self::ExtractVerifiedSlice { verified_slice: rs },
            ) => ls == rs,
            (
                Self::VerifySliceProof { verified_bytes: lb },
                Self::VerifySliceProof { verified_bytes: rb },
            ) => lb == rb,
            (
                Self::AnswerCustodyChallenge { audit_packet: lp },
                Self::AnswerCustodyChallenge { audit_packet: rp },
            ) => lp == rp,
            (
                Self::AuditCustodyResponse { outcome: lo },
                Self::AuditCustodyResponse { outcome: ro },
            ) => lo == ro,
            (Self::DigestBytes64 { digest: ld }, Self::DigestBytes64 { digest: rd }) => ld == rd,
            (Self::ExpandXof { xof_output: lx }, Self::ExpandXof { xof_output: rx }) => lx == rx,
            (
                Self::CommitMerkle { .. },
                Self::ExtractVerifiedSlice { .. }
                | Self::VerifySliceProof { .. }
                | Self::AnswerCustodyChallenge { .. }
                | Self::AuditCustodyResponse { .. }
                | Self::DigestBytes64 { .. }
                | Self::ExpandXof { .. },
            )
            | (
                Self::ExtractVerifiedSlice { .. },
                Self::CommitMerkle { .. }
                | Self::VerifySliceProof { .. }
                | Self::AnswerCustodyChallenge { .. }
                | Self::AuditCustodyResponse { .. }
                | Self::DigestBytes64 { .. }
                | Self::ExpandXof { .. },
            )
            | (
                Self::VerifySliceProof { .. },
                Self::CommitMerkle { .. }
                | Self::ExtractVerifiedSlice { .. }
                | Self::AnswerCustodyChallenge { .. }
                | Self::AuditCustodyResponse { .. }
                | Self::DigestBytes64 { .. }
                | Self::ExpandXof { .. },
            )
            | (
                Self::AnswerCustodyChallenge { .. },
                Self::CommitMerkle { .. }
                | Self::ExtractVerifiedSlice { .. }
                | Self::VerifySliceProof { .. }
                | Self::AuditCustodyResponse { .. }
                | Self::DigestBytes64 { .. }
                | Self::ExpandXof { .. },
            )
            | (
                Self::AuditCustodyResponse { .. },
                Self::CommitMerkle { .. }
                | Self::ExtractVerifiedSlice { .. }
                | Self::VerifySliceProof { .. }
                | Self::AnswerCustodyChallenge { .. }
                | Self::DigestBytes64 { .. }
                | Self::ExpandXof { .. },
            )
            | (
                Self::DigestBytes64 { .. },
                Self::CommitMerkle { .. }
                | Self::ExtractVerifiedSlice { .. }
                | Self::VerifySliceProof { .. }
                | Self::AnswerCustodyChallenge { .. }
                | Self::AuditCustodyResponse { .. }
                | Self::ExpandXof { .. },
            )
            | (
                Self::ExpandXof { .. },
                Self::CommitMerkle { .. }
                | Self::ExtractVerifiedSlice { .. }
                | Self::VerifySliceProof { .. }
                | Self::AnswerCustodyChallenge { .. }
                | Self::AuditCustodyResponse { .. }
                | Self::DigestBytes64 { .. },
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingOutput {}
