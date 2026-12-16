//! Closed metadata projections, single-use input recovery, and test-configuration envelope equality for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use super::interface::{
    HashingDigestOutput, HashingDigestOutputForm, HashingDigestSourceForm,
    HashingDigestSourceInput, HashingInput, HashingInputForm, HashingOperationKind,
    HashingStagePlanParams, HashingVerifiedBytesForm, HashingXofOutputEnvelope,
    HashingXofOutputEnvelopeForm,
};

impl HashingVerifiedBytesForm {
    /// Returns the committed [`MerkleObjectRole`] projected by this verified-bytes form.
    #[must_use]
    pub const fn role(self) -> MerkleObjectRole {
        match self {
            Self::PlaintextPublic { .. } | Self::PlaintextKeyed { .. } => {
                MerkleObjectRole::Plaintext
            }
            Self::Ciphertext { .. } => MerkleObjectRole::Ciphertext,
            Self::Sidecar { .. } => MerkleObjectRole::Sidecar,
        }
    }

    /// Returns the [`CommitmentSchemeId`] governing this verified-bytes form (`CtMerkle512_4kV1` on `PlaintextPublic`).
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::PlaintextPublic { .. } => CommitmentSchemeId::CtMerkle512_4kV1,
            Self::PlaintextKeyed { scheme_id, .. }
            | Self::Ciphertext { scheme_id, .. }
            | Self::Sidecar { scheme_id, .. } => scheme_id,
        }
    }

    /// Returns the optional [`PlaintextRootDisclosureMode`] projected by this verified-bytes form.
    #[must_use]
    pub const fn disclosure_mode(self) -> Option<PlaintextRootDisclosureMode> {
        match self {
            Self::PlaintextPublic { .. } => Some(PlaintextRootDisclosureMode::Public),
            Self::PlaintextKeyed { .. } => Some(PlaintextRootDisclosureMode::Keyed),
            Self::Ciphertext { .. } | Self::Sidecar { .. } => None,
        }
    }

    /// Returns the static upper bound on verified slice payload bytes declared by this form.
    #[must_use]
    pub const fn max_slice_bytes(self) -> u32 {
        match self {
            Self::PlaintextPublic { max_slice_bytes }
            | Self::PlaintextKeyed {
                max_slice_bytes, ..
            }
            | Self::Ciphertext {
                max_slice_bytes, ..
            }
            | Self::Sidecar {
                max_slice_bytes, ..
            } => max_slice_bytes,
        }
    }

    /// Returns the distinct nonzero `u8` variant discriminant (`1_u8..=4_u8`) for canonical `V1` framing.
    #[must_use]
    pub const fn variant_wire_code(self) -> u8 {
        match self {
            Self::PlaintextPublic { .. } => 1_u8,
            Self::PlaintextKeyed { .. } => 2_u8,
            Self::Ciphertext { .. } => 3_u8,
            Self::Sidecar { .. } => 4_u8,
        }
    }
}

impl HashingStagePlanParams {
    /// Projects the [`HashingOperationKind`] selected by these stage plan parameters.
    #[must_use]
    pub const fn operation_kind(&self) -> HashingOperationKind {
        match self {
            Self::CommitMerkle { .. } => HashingOperationKind::CommitMerkle,
            Self::ExtractVerifiedSlice { .. } => HashingOperationKind::ExtractVerifiedSlice,
            Self::VerifySliceProof { .. } => HashingOperationKind::VerifySliceProof,
            Self::AnswerCustodyChallenge { .. } => HashingOperationKind::AnswerCustodyChallenge,
            Self::AuditCustodyResponse => HashingOperationKind::AuditCustodyResponse,
            Self::DigestBytes64 { .. } => HashingOperationKind::DigestBytes64,
            Self::ExpandXof { .. } => HashingOperationKind::ExpandXof,
        }
    }
}

impl HashingDigestSourceInput {
    /// Projects the closed [`HashingDigestSourceForm`] of the carried source product without reading payload bytes.
    #[must_use]
    pub const fn form(&self) -> HashingDigestSourceForm {
        match self {
            Self::PublicBytes(product) => HashingDigestSourceForm::PublicBytes(product.form()),
            Self::SecretMaterial(product) => {
                HashingDigestSourceForm::SecretMaterial(product.form())
            }
            Self::SingleUseMaterial(product) => {
                HashingDigestSourceForm::SingleUseMaterial(product.form())
            }
        }
    }

    /// Extracts the unconsumed [`SingleUseWrapper`] by move when `self` carries `SingleUseMaterial`, or `None`
    /// otherwise.
    #[must_use]
    pub fn into_unconsumed_single_use_wrapper(self) -> Option<SingleUseWrapper> {
        match self {
            Self::SingleUseMaterial(product) => Some(product.into_unconsumed_single_use_wrapper()),
            Self::PublicBytes(_) | Self::SecretMaterial(_) => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingDigestSourceInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::PublicBytes(left), Self::PublicBytes(right)) => left == right,
            (Self::SecretMaterial(left), Self::SecretMaterial(right)) => left == right,
            (Self::SingleUseMaterial(left), Self::SingleUseMaterial(right)) => left == right,
            (Self::PublicBytes(_), Self::SecretMaterial(_) | Self::SingleUseMaterial(_))
            | (Self::SecretMaterial(_), Self::PublicBytes(_) | Self::SingleUseMaterial(_))
            | (Self::SingleUseMaterial(_), Self::PublicBytes(_) | Self::SecretMaterial(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingDigestSourceInput {}

impl HashingInputForm {
    /// Projects the [`HashingOperationKind`] of this input form descriptor.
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
}

impl HashingInput {
    /// Projects the closed [`HashingInputForm`] of all carried slot products without reading payload bytes.
    #[must_use]
    pub fn form(&self) -> HashingInputForm {
        match self {
            Self::CommitMerkle {
                payload_bytes,
                verification_secret,
            } => HashingInputForm::CommitMerkle {
                payload_bytes: payload_bytes.form(),
                verification_secret: verification_secret.as_ref().map(
                    protocol_products::merkle_commitment::MerkleVerificationSecretProduct::form,
                ),
            },
            Self::ExtractVerifiedSlice {
                object_bytes,
                outboard,
                slice_range,
                verification_secret,
            } => HashingInputForm::ExtractVerifiedSlice {
                object_bytes: object_bytes.form(),
                outboard: outboard.form(),
                slice_range: slice_range.form(),
                verification_secret: verification_secret.as_ref().map(
                    protocol_products::merkle_commitment::MerkleVerificationSecretProduct::form,
                ),
            },
            Self::VerifySliceProof {
                expected_root,
                candidate_slice,
                verification_secret,
            } => HashingInputForm::VerifySliceProof {
                expected_root: expected_root.form(),
                candidate_slice: candidate_slice.form(),
                verification_secret: verification_secret.as_ref().map(
                    protocol_products::merkle_commitment::MerkleVerificationSecretProduct::form,
                ),
            },
            Self::AnswerCustodyChallenge {
                object_bytes,
                outboard,
                challenge_request,
                verification_secret,
            } => HashingInputForm::AnswerCustodyChallenge {
                object_bytes: object_bytes.form(),
                outboard: outboard
                    .as_ref()
                    .map(protocol_products::merkle_commitment::MerkleOutboardProduct::form),
                challenge_request: challenge_request.form(),
                verification_secret: verification_secret.as_ref().map(
                    protocol_products::merkle_commitment::MerkleVerificationSecretProduct::form,
                ),
            },
            Self::AuditCustodyResponse {
                challenge_request,
                audit_packet,
                verification_secret,
            } => HashingInputForm::AuditCustodyResponse {
                challenge_request: challenge_request.form(),
                audit_packet: audit_packet.form(),
                verification_secret: verification_secret.as_ref().map(
                    protocol_products::merkle_commitment::MerkleVerificationSecretProduct::form,
                ),
            },
            Self::DigestBytes64 {
                public_prefix,
                source,
            } => HashingInputForm::DigestBytes64 {
                public_prefix: public_prefix
                    .as_ref()
                    .map(super::interface::HashingByteInputProduct::form),
                source: source.form(),
            },
            Self::ExpandXof {
                public_prefix,
                source,
            } => HashingInputForm::ExpandXof {
                public_prefix: public_prefix
                    .as_ref()
                    .map(super::interface::HashingByteInputProduct::form),
                source: source.form(),
            },
        }
    }

    /// Moves every unconsumed [`SingleUseWrapper`] out of `self` for pre-effect error recovery without copying or
    /// committing single-use custody.
    #[must_use]
    pub fn into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper> {
        match self {
            Self::DigestBytes64 { source, .. } | Self::ExpandXof { source, .. } => {
                match source.into_unconsumed_single_use_wrapper() {
                    Some(wrapper) => vec![wrapper],
                    None => Vec::new(),
                }
            }
            Self::CommitMerkle { .. }
            | Self::ExtractVerifiedSlice { .. }
            | Self::VerifySliceProof { .. }
            | Self::AnswerCustodyChallenge { .. }
            | Self::AuditCustodyResponse { .. } => Vec::new(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::CommitMerkle {
                    payload_bytes: lp,
                    verification_secret: ls,
                },
                Self::CommitMerkle {
                    payload_bytes: rp,
                    verification_secret: rs,
                },
            ) => lp == rp && ls == rs,
            (
                Self::ExtractVerifiedSlice {
                    object_bytes: lo,
                    outboard: lob,
                    slice_range: lr,
                    verification_secret: ls,
                },
                Self::ExtractVerifiedSlice {
                    object_bytes: ro,
                    outboard: rob,
                    slice_range: rr,
                    verification_secret: rs,
                },
            ) => lo == ro && lob == rob && lr == rr && ls == rs,
            (
                Self::VerifySliceProof {
                    expected_root: lr,
                    candidate_slice: lc,
                    verification_secret: ls,
                },
                Self::VerifySliceProof {
                    expected_root: rr,
                    candidate_slice: rc,
                    verification_secret: rs,
                },
            ) => lr == rr && lc == rc && ls == rs,
            (
                Self::AnswerCustodyChallenge {
                    object_bytes: lo,
                    outboard: lob,
                    challenge_request: lreq,
                    verification_secret: ls,
                },
                Self::AnswerCustodyChallenge {
                    object_bytes: ro,
                    outboard: rob,
                    challenge_request: rreq,
                    verification_secret: rs,
                },
            ) => lo == ro && lob == rob && lreq == rreq && ls == rs,
            (
                Self::AuditCustodyResponse {
                    challenge_request: lreq,
                    audit_packet: lpkt,
                    verification_secret: ls,
                },
                Self::AuditCustodyResponse {
                    challenge_request: rreq,
                    audit_packet: rpkt,
                    verification_secret: rs,
                },
            ) => lreq == rreq && lpkt == rpkt && ls == rs,
            (
                Self::DigestBytes64 {
                    public_prefix: lp,
                    source: ls,
                },
                Self::DigestBytes64 {
                    public_prefix: rp,
                    source: rs,
                },
            )
            | (
                Self::ExpandXof {
                    public_prefix: lp,
                    source: ls,
                },
                Self::ExpandXof {
                    public_prefix: rp,
                    source: rs,
                },
            ) => lp == rp && ls == rs,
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
impl Eq for HashingInput {}

impl HashingDigestOutput {
    /// Projects the closed [`HashingDigestOutputForm`] of the carried digest product.
    #[must_use]
    pub const fn form(&self) -> HashingDigestOutputForm {
        match self {
            Self::PublicDigest(product) => HashingDigestOutputForm::PublicDigest(product.form()),
            Self::SecretDigest(product) => HashingDigestOutputForm::SecretDigest(product.form()),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingDigestOutput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::PublicDigest(left), Self::PublicDigest(right)) => left == right,
            (Self::SecretDigest(left), Self::SecretDigest(right)) => left == right,
            (Self::PublicDigest(_), Self::SecretDigest(_))
            | (Self::SecretDigest(_), Self::PublicDigest(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingDigestOutput {}

impl HashingXofOutputEnvelope {
    /// Projects the closed [`HashingXofOutputEnvelopeForm`] of the carried XOF stream product.
    #[must_use]
    pub const fn form(&self) -> HashingXofOutputEnvelopeForm {
        match self {
            Self::PublicStream(product) => {
                HashingXofOutputEnvelopeForm::PublicStream(product.form())
            }
            Self::SecretStream(product) => {
                HashingXofOutputEnvelopeForm::SecretStream(product.form())
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingXofOutputEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::PublicStream(left), Self::PublicStream(right)) => left == right,
            (Self::SecretStream(left), Self::SecretStream(right)) => left == right,
            (Self::PublicStream(_), Self::SecretStream(_))
            | (Self::SecretStream(_), Self::PublicStream(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingXofOutputEnvelope {}
