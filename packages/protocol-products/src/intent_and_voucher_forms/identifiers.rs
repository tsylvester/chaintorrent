//! Closed domain, encoding-version, `CAIP-2` namespace, intent-action, and claim-proof-class identifiers and per-scheme signature byte bounds (`BS32@v3`, `LC-13@v2`, `PC-03@v2`, `X33@v2`, `XA-01@v3`).

use canonical_codec::field_frame::ByteLengthBounds;

use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    ClaimProofClassIdentifier, ClaimProofClassIdentifierAdmissionReturn, ED25519_SIGNATURE_BYTES,
    IntentActionKind, IntentActionKindAdmissionReturn, IntentAndVoucherDomain,
    IntentAndVoucherDomainAdmissionReturn, IntentAndVoucherEncodingVersion,
    IntentAndVoucherEncodingVersionAdmissionReturn, InternalAdmissionReturn,
    MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES, MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
    MAX_ECDSA_P256_SIGNATURE_BYTES, MAX_ECDSA_P384_SIGNATURE_BYTES, MAX_SECP256K1_SIGNATURE_BYTES,
    MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES, MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
    MIN_ECDSA_P256_SIGNATURE_BYTES, MIN_ECDSA_P384_SIGNATURE_BYTES, MIN_SECP256K1_SIGNATURE_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
};
use super::interface_caip2::{Caip2ChainNamespace, Caip2ChainNamespaceAdmissionReturn};
use super::interface_error::IntentAndVoucherFormsError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: IntentAndVoucherDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(IntentAndVoucherFormsError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_u8_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: IntentAndVoucherDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain, wire_code })
}

impl IntentAndVoucherDomain {
    /// Complete ordered array of all seven closed [`IntentAndVoucherDomain`] variants.
    pub const ALL: [Self; 7] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::Caip2ChainNamespace,
        Self::IntentAction,
        Self::ClaimProofClass,
        Self::SignedIntentForm,
        Self::ClaimVoucherForm,
    ];

    /// Total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::Caip2ChainNamespace => "caip2_chain_namespace",
            Self::IntentAction => "intent_action",
            Self::ClaimProofClass => "claim_proof_class",
            Self::SignedIntentForm => "signed_intent_form",
            Self::ClaimVoucherForm => "claim_voucher_form",
        }
    }

    /// Admits boundary text into its owning [`IntentAndVoucherDomain`] variant.
    pub fn try_from_name(name: &str) -> IntentAndVoucherDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::Caip2ChainNamespace => 3,
            Self::IntentAction => 4,
            Self::ClaimProofClass => 5,
            Self::SignedIntentForm => 6,
            Self::ClaimVoucherForm => 7,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IntentAndVoucherDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IntentAndVoucherDomainAdmissionReturn {
        admit_by_u8_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for IntentAndVoucherDomain {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> IntentAndVoucherDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IntentAndVoucherDomain {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: u8) -> IntentAndVoucherDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IntentAndVoucherEncodingVersion {
    /// Complete ordered array of all closed [`IntentAndVoucherEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into its owning [`IntentAndVoucherEncodingVersion`] variant.
    pub fn try_from_name(name: &str) -> IntentAndVoucherEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IntentAndVoucherDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IntentAndVoucherEncodingVersion`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IntentAndVoucherEncodingVersionAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            IntentAndVoucherDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for IntentAndVoucherEncodingVersion {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> IntentAndVoucherEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IntentAndVoucherEncodingVersion {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: u8) -> IntentAndVoucherEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl Caip2ChainNamespace {
    /// Complete ordered array of both closed [`Caip2ChainNamespace`] variants.
    pub const ALL: [Self; 2] = [Self::Eip155, Self::ChainPq];

    /// Total canonical lowercase snake-case spelling for this `CAIP-2` chain namespace.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Eip155 => "eip155",
            Self::ChainPq => "chainpq",
        }
    }

    /// Admits boundary text into its owning [`Caip2ChainNamespace`] variant.
    pub fn try_from_name(name: &str) -> Caip2ChainNamespaceAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IntentAndVoucherDomain::Caip2ChainNamespace,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Eip155 => 1,
            Self::ChainPq => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`Caip2ChainNamespace`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> Caip2ChainNamespaceAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            IntentAndVoucherDomain::Caip2ChainNamespace,
            wire_code,
        )
    }
}

impl TryFrom<&str> for Caip2ChainNamespace {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> Caip2ChainNamespaceAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for Caip2ChainNamespace {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: u8) -> Caip2ChainNamespaceAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IntentActionKind {
    /// Complete ordered array of all twenty-six closed [`IntentActionKind`] variants.
    pub const ALL: [Self; 26] = [
        Self::BindHandshakeKey,
        Self::RotatePqKeyCommitment,
        Self::AdmitDevice,
        Self::RescopeDevice,
        Self::RevokeDevice,
        Self::RegisterEnvelopeKeys,
        Self::RequestGrants,
        Self::WithdrawGrantRequests,
        Self::Grant,
        Self::Mint,
        Self::Lock,
        Self::Deliver,
        Self::WithdrawLapsedLock,
        Self::Replace,
        Self::RegisterAsset,
        Self::RegisterDeployment,
        Self::AddSidecar,
        Self::RegisterParameterSet,
        Self::RetireParameterSet,
        Self::RegisterEscrow,
        Self::ClaimEscrow,
        Self::TransferAuthority,
        Self::RotateSourceKey,
        Self::RevokeSourceKey,
        Self::RotateVerifierKey,
        Self::RevokeVerifierKey,
    ];

    /// Total canonical lowercase snake-case spelling for this signed-intent action kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BindHandshakeKey => "bind_handshake_key",
            Self::RotatePqKeyCommitment => "rotate_pq_key_commitment",
            Self::AdmitDevice => "admit_device",
            Self::RescopeDevice => "rescope_device",
            Self::RevokeDevice => "revoke_device",
            Self::RegisterEnvelopeKeys => "register_envelope_keys",
            Self::RequestGrants => "request_grants",
            Self::WithdrawGrantRequests => "withdraw_grant_requests",
            Self::Grant => "grant",
            Self::Mint => "mint",
            Self::Lock => "lock",
            Self::Deliver => "deliver",
            Self::WithdrawLapsedLock => "withdraw_lapsed_lock",
            Self::Replace => "replace",
            Self::RegisterAsset => "register_asset",
            Self::RegisterDeployment => "register_deployment",
            Self::AddSidecar => "add_sidecar",
            Self::RegisterParameterSet => "register_parameter_set",
            Self::RetireParameterSet => "retire_parameter_set",
            Self::RegisterEscrow => "register_escrow",
            Self::ClaimEscrow => "claim_escrow",
            Self::TransferAuthority => "transfer_authority",
            Self::RotateSourceKey => "rotate_source_key",
            Self::RevokeSourceKey => "revoke_source_key",
            Self::RotateVerifierKey => "rotate_verifier_key",
            Self::RevokeVerifierKey => "revoke_verifier_key",
        }
    }

    /// Admits boundary text into its owning [`IntentActionKind`] variant.
    pub fn try_from_name(name: &str) -> IntentActionKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IntentAndVoucherDomain::IntentAction,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=26_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BindHandshakeKey => 1,
            Self::RotatePqKeyCommitment => 2,
            Self::AdmitDevice => 3,
            Self::RescopeDevice => 4,
            Self::RevokeDevice => 5,
            Self::RegisterEnvelopeKeys => 6,
            Self::RequestGrants => 7,
            Self::WithdrawGrantRequests => 8,
            Self::Grant => 9,
            Self::Mint => 10,
            Self::Lock => 11,
            Self::Deliver => 12,
            Self::WithdrawLapsedLock => 13,
            Self::Replace => 14,
            Self::RegisterAsset => 15,
            Self::RegisterDeployment => 16,
            Self::AddSidecar => 17,
            Self::RegisterParameterSet => 18,
            Self::RetireParameterSet => 19,
            Self::RegisterEscrow => 20,
            Self::ClaimEscrow => 21,
            Self::TransferAuthority => 22,
            Self::RotateSourceKey => 23,
            Self::RevokeSourceKey => 24,
            Self::RotateVerifierKey => 25,
            Self::RevokeVerifierKey => 26,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IntentActionKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IntentActionKindAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            IntentAndVoucherDomain::IntentAction,
            wire_code,
        )
    }

    /// Returns `true` for control-branch account mutations (`BindHandshakeKey`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, and `RevokeDevice`, `LC-13`).
    #[must_use]
    pub const fn requires_control_branch(self) -> bool {
        match self {
            Self::BindHandshakeKey
            | Self::RotatePqKeyCommitment
            | Self::AdmitDevice
            | Self::RescopeDevice
            | Self::RevokeDevice => true,
            Self::RegisterEnvelopeKeys
            | Self::RequestGrants
            | Self::WithdrawGrantRequests
            | Self::Grant
            | Self::Mint
            | Self::Lock
            | Self::Deliver
            | Self::WithdrawLapsedLock
            | Self::Replace
            | Self::RegisterAsset
            | Self::RegisterDeployment
            | Self::AddSidecar
            | Self::RegisterParameterSet
            | Self::RetireParameterSet
            | Self::RegisterEscrow
            | Self::ClaimEscrow
            | Self::TransferAuthority
            | Self::RotateSourceKey
            | Self::RevokeSourceKey
            | Self::RotateVerifierKey
            | Self::RevokeVerifierKey => false,
        }
    }
}

impl TryFrom<&str> for IntentActionKind {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> IntentActionKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IntentActionKind {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: u8) -> IntentActionKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ClaimProofClassIdentifier {
    /// Complete ordered array of both closed [`ClaimProofClassIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Provenance, Self::MaintainerOauth];

    /// Total canonical lowercase snake-case spelling for this publisher claim-proof class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Provenance => "provenance",
            Self::MaintainerOauth => "maintainer_oauth",
        }
    }

    /// Admits boundary text into its owning [`ClaimProofClassIdentifier`] variant.
    pub fn try_from_name(name: &str) -> ClaimProofClassIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IntentAndVoucherDomain::ClaimProofClass,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Provenance => 1,
            Self::MaintainerOauth => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`ClaimProofClassIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ClaimProofClassIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            IntentAndVoucherDomain::ClaimProofClass,
            wire_code,
        )
    }

    /// Orders `Provenance` (`2_u8`) strictly above `MaintainerOauth` (`1_u8`) (`PC-03`).
    #[must_use]
    pub const fn strength_rank(self) -> u8 {
        match self {
            Self::Provenance => 2,
            Self::MaintainerOauth => 1,
        }
    }
}

impl TryFrom<&str> for ClaimProofClassIdentifier {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> ClaimProofClassIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ClaimProofClassIdentifier {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: u8) -> ClaimProofClassIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

/// Returns the inclusive canonical signature `ByteLengthBounds` for `scheme_id` (`X33`, `XA-01`).
#[must_use]
pub const fn signature_byte_bounds_for_scheme(scheme_id: SignatureSchemeId) -> ByteLengthBounds {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => ByteLengthBounds {
            min_bytes: ML_DSA_87_SIGNATURE_BYTES,
            max_bytes: ML_DSA_87_SIGNATURE_BYTES,
        },
        SignatureSchemeId::MlDsa65 => ByteLengthBounds {
            min_bytes: ML_DSA_65_SIGNATURE_BYTES,
            max_bytes: ML_DSA_65_SIGNATURE_BYTES,
        },
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => ByteLengthBounds {
            min_bytes: MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
            max_bytes: MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
        },
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => ByteLengthBounds {
            min_bytes: MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES,
            max_bytes: MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES,
        },
        SignatureSchemeId::Ed25519 => ByteLengthBounds {
            min_bytes: ED25519_SIGNATURE_BYTES,
            max_bytes: ED25519_SIGNATURE_BYTES,
        },
        SignatureSchemeId::Secp256k1 => ByteLengthBounds {
            min_bytes: MIN_SECP256K1_SIGNATURE_BYTES,
            max_bytes: MAX_SECP256K1_SIGNATURE_BYTES,
        },
        SignatureSchemeId::EcdsaP256 => ByteLengthBounds {
            min_bytes: MIN_ECDSA_P256_SIGNATURE_BYTES,
            max_bytes: MAX_ECDSA_P256_SIGNATURE_BYTES,
        },
        SignatureSchemeId::EcdsaP384 => ByteLengthBounds {
            min_bytes: MIN_ECDSA_P384_SIGNATURE_BYTES,
            max_bytes: MAX_ECDSA_P384_SIGNATURE_BYTES,
        },
    }
}
