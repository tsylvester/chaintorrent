//! Closed bounded form-descriptor implementations, `FieldFrameSchema` definitions, and multi-variant view projections for [`super`].

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorFormDescriptorAdmissionReturn,
    DidVerificationMethodEncoding, HANDSHAKE_KEY_COMMITMENT_ABI_BYTES,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentFormDescriptorAdmissionReturn,
    KeyCommitmentDomain, KeyCommitmentFormSchemaReturn, MAX_AKP_DID_DOCUMENT_ANCHOR_ABI_BYTES,
    MAX_DID_DOCUMENT_JCS_BYTES, MAX_MULTIKEY_DID_DOCUMENT_ANCHOR_ABI_BYTES,
    MIN_DID_DOCUMENT_JCS_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    ON_CHAIN_DID_DOCUMENT_ANCHOR_ABI_BYTES, PINNED_TLS_PROFILE_ABI_BYTES,
    PQ_KEY_COMMITMENT_INITIAL_ABI_BYTES, PQ_KEY_COMMITMENT_ROTATED_ABI_BYTES,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptorAdmissionReturn, SignatureSchemeId,
    TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorFormDescriptorAdmissionReturn, WEBPKI_TLS_PROFILE_ABI_BYTES,
};
use super::interface_error::KeyCommitmentError;
use super::interface_products::{
    DidDocumentAnchorView, PqKeyCommitmentView, TlsProfileDescriptorView,
};

fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
) -> KeyCommitmentFormSchemaReturn {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(KeyCommitmentError::CanonicalCodec)
}

impl HandshakeKeyCommitmentFormDescriptor {
    /// Complete ordered array of all three closed [`HandshakeKeyCommitmentFormDescriptor`] variants.
    pub const ALL: [Self; 3] = [
        Self::PostQuantumOrHybridHandshake,
        Self::LaunchStageHandshake,
        Self::AnySchemeSigner,
    ];

    /// Total canonical lowercase snake-case spelling for this handshake commitment form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PostQuantumOrHybridHandshake => "handshake_key_commitment_pq_or_hybrid",
            Self::LaunchStageHandshake => "handshake_key_commitment_launch_stage",
            Self::AnySchemeSigner => "handshake_key_commitment_any_scheme_signer",
        }
    }

    /// Admits boundary text into [`HandshakeKeyCommitmentFormDescriptor`].
    pub fn try_from_name(name: &str) -> HandshakeKeyCommitmentFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::HandshakeKeyCommitmentForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PostQuantumOrHybridHandshake => 1,
            Self::LaunchStageHandshake => 2,
            Self::AnySchemeSigner => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`HandshakeKeyCommitmentFormDescriptor`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> HandshakeKeyCommitmentFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::HandshakeKeyCommitmentForm,
            wire_code,
        )
    }

    /// Checks whether `self` admits `scheme_id`.
    #[must_use]
    pub const fn admits_scheme(self, scheme_id: SignatureSchemeId) -> bool {
        match self {
            Self::PostQuantumOrHybridHandshake => scheme_id.is_post_quantum_or_hybrid(),
            Self::LaunchStageHandshake => scheme_id.is_admitted_for_handshake_binding(),
            Self::AnySchemeSigner => true,
        }
    }

    /// Returns the validated `FieldFrameSchema` (`[Uint16, Bytes64]`, `max_encoded_bytes: 96`).
    pub fn schema(self) -> KeyCommitmentFormSchemaReturn {
        match self {
            Self::PostQuantumOrHybridHandshake
            | Self::LaunchStageHandshake
            | Self::AnySchemeSigner => build_schema(
                vec![FieldDescriptor::Uint16, FieldDescriptor::Bytes64],
                HANDSHAKE_KEY_COMMITMENT_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for HandshakeKeyCommitmentFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> HandshakeKeyCommitmentFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HandshakeKeyCommitmentFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> HandshakeKeyCommitmentFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PqKeyCommitmentFormDescriptor {
    /// Complete ordered array of both closed [`PqKeyCommitmentFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::InitialMlDsa87Anchor, Self::RotationGuardedMlDsa87];

    /// Total canonical lowercase snake-case spelling for this post-quantum anchor form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InitialMlDsa87Anchor => "pq_key_commitment_initial_ml_dsa_87",
            Self::RotationGuardedMlDsa87 => "pq_key_commitment_rotation_guarded_ml_dsa_87",
        }
    }

    /// Admits boundary text into [`PqKeyCommitmentFormDescriptor`].
    pub fn try_from_name(name: &str) -> PqKeyCommitmentFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::PqKeyCommitmentForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InitialMlDsa87Anchor => 1,
            Self::RotationGuardedMlDsa87 => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`PqKeyCommitmentFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> PqKeyCommitmentFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::PqKeyCommitmentForm,
            wire_code,
        )
    }

    /// Returns the validated `FieldFrameSchema` for this post-quantum anchor form.
    pub fn schema(self) -> KeyCommitmentFormSchemaReturn {
        match self {
            Self::InitialMlDsa87Anchor => build_schema(
                vec![FieldDescriptor::Uint16, FieldDescriptor::Bytes64],
                PQ_KEY_COMMITMENT_INITIAL_ABI_BYTES,
            ),
            Self::RotationGuardedMlDsa87 => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                        max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                    }),
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: ML_DSA_87_SIGNATURE_BYTES,
                        max_bytes: ML_DSA_87_SIGNATURE_BYTES,
                    }),
                ],
                PQ_KEY_COMMITMENT_ROTATED_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for PqKeyCommitmentFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> PqKeyCommitmentFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PqKeyCommitmentFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> PqKeyCommitmentFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DidDocumentAnchorFormDescriptor {
    /// Complete ordered array of all three closed [`DidDocumentAnchorFormDescriptor`] variants.
    pub const ALL: [Self; 3] = [
        Self::OnChainJcsDigest,
        Self::W3cCidRfc9964AkpProfile,
        Self::W3cCidMultikeyDocument,
    ];

    /// Total canonical lowercase snake-case spelling for this DID-document anchor form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OnChainJcsDigest => "did_document_anchor_on_chain_jcs_digest",
            Self::W3cCidRfc9964AkpProfile => "did_document_anchor_w3c_cid_rfc9964_akp_profile",
            Self::W3cCidMultikeyDocument => "did_document_anchor_w3c_cid_multikey_document",
        }
    }

    /// Admits boundary text into [`DidDocumentAnchorFormDescriptor`].
    pub fn try_from_name(name: &str) -> DidDocumentAnchorFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::DidDocumentAnchorForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OnChainJcsDigest => 1,
            Self::W3cCidRfc9964AkpProfile => 2,
            Self::W3cCidMultikeyDocument => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`DidDocumentAnchorFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> DidDocumentAnchorFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::DidDocumentAnchorForm,
            wire_code,
        )
    }

    /// Projects the required [`DidVerificationMethodEncoding`] for profile-bearing DID forms (`None` for `OnChainJcsDigest`).
    #[must_use]
    pub const fn verification_method_encoding(self) -> Option<DidVerificationMethodEncoding> {
        match self {
            Self::OnChainJcsDigest => None,
            Self::W3cCidRfc9964AkpProfile => Some(DidVerificationMethodEncoding::JsonWebKeyAkp),
            Self::W3cCidMultikeyDocument => Some(DidVerificationMethodEncoding::Multikey),
        }
    }

    /// Returns the validated `FieldFrameSchema` for this DID-document anchor form.
    pub fn schema(self) -> KeyCommitmentFormSchemaReturn {
        let jcs_bounds = ByteLengthBounds {
            min_bytes: MIN_DID_DOCUMENT_JCS_BYTES,
            max_bytes: MAX_DID_DOCUMENT_JCS_BYTES,
        };
        match self {
            Self::OnChainJcsDigest => build_schema(
                vec![FieldDescriptor::Bytes64],
                ON_CHAIN_DID_DOCUMENT_ANCHOR_ABI_BYTES,
            ),
            Self::W3cCidRfc9964AkpProfile => build_schema(
                vec![
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(jcs_bounds),
                ],
                MAX_AKP_DID_DOCUMENT_ANCHOR_ABI_BYTES,
            ),
            Self::W3cCidMultikeyDocument => build_schema(
                vec![
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(jcs_bounds),
                ],
                MAX_MULTIKEY_DID_DOCUMENT_ANCHOR_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for DidDocumentAnchorFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> DidDocumentAnchorFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DidDocumentAnchorFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> DidDocumentAnchorFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TlsProfileDescriptorFormDescriptor {
    /// Complete ordered array of both closed [`TlsProfileDescriptorFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::PinnedMlDsa87Channel, Self::WebPkiBrowserEndpoint];

    /// Total canonical lowercase snake-case spelling for this TLS 1.3 transport-profile form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PinnedMlDsa87Channel => "tls_profile_pinned_ml_dsa_87_channel",
            Self::WebPkiBrowserEndpoint => "tls_profile_webpki_browser_endpoint",
        }
    }

    /// Admits boundary text into [`TlsProfileDescriptorFormDescriptor`].
    pub fn try_from_name(name: &str) -> TlsProfileDescriptorFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::TlsProfileDescriptorForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PinnedMlDsa87Channel => 1,
            Self::WebPkiBrowserEndpoint => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`TlsProfileDescriptorFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> TlsProfileDescriptorFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::TlsProfileDescriptorForm,
            wire_code,
        )
    }

    /// Projects the mandatory [`TlsPeerAuthenticationMode`] for `self`.
    #[must_use]
    pub const fn peer_authentication_mode(self) -> TlsPeerAuthenticationMode {
        match self {
            Self::PinnedMlDsa87Channel => TlsPeerAuthenticationMode::PinnedPureMlDsa87,
            Self::WebPkiBrowserEndpoint => TlsPeerAuthenticationMode::WebPkiHybridChain,
        }
    }

    /// Returns the validated `FieldFrameSchema` for this TLS 1.3 profile form.
    pub fn schema(self) -> KeyCommitmentFormSchemaReturn {
        match self {
            Self::PinnedMlDsa87Channel => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                ],
                PINNED_TLS_PROFILE_ABI_BYTES,
            ),
            Self::WebPkiBrowserEndpoint => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                ],
                WEBPKI_TLS_PROFILE_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for TlsProfileDescriptorFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> TlsProfileDescriptorFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for TlsProfileDescriptorFormDescriptor {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> TlsProfileDescriptorFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PqKeyCommitmentView {
    /// Projects the closed [`PqKeyCommitmentFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> PqKeyCommitmentFormDescriptor {
        match self {
            Self::InitialAnchor(_) => PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            Self::RotationGuarded(_) => PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        }
    }
}

impl DidDocumentAnchorView {
    /// Projects the closed [`DidDocumentAnchorFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> DidDocumentAnchorFormDescriptor {
        match self {
            Self::OnChainJcsDigest(_) => DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            Self::W3cCidRfc9964AkpProfile(_) => {
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile
            }
            Self::W3cCidMultikeyDocument(_) => {
                DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument
            }
        }
    }
}

impl TlsProfileDescriptorView {
    /// Projects the closed [`TlsProfileDescriptorFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> TlsProfileDescriptorFormDescriptor {
        match self {
            Self::PinnedMlDsa87Channel(_) => {
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
            }
            Self::WebPkiBrowserEndpoint(_) => {
                TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
            }
        }
    }
}
