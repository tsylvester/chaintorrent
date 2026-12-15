//! Closed replay-keying, DID-representation, and TLS 1.3 profile identifier implementations for [`super`].

use super::identifiers::{admit_by_name, admit_by_u8_wire_code, admit_by_u16_wire_code};
use super::interface::{
    DidKeyAgreementSuiteIdentifier, DidKeyAgreementSuiteIdentifierAdmissionReturn,
    DidVerificationMethodEncoding, DidVerificationMethodEncodingAdmissionReturn,
    KeyCommitmentDomain, ReplayKeyingModeIdentifier, ReplayKeyingModeIdentifierAdmissionReturn,
    TLS_CIPHER_SUITE_AES_256_GCM_SHA384_CODE, TLS_GROUP_SECP384R1_MLKEM1024_CODE,
    TLS_GROUP_X25519_MLKEM768_CODE, TlsCipherSuiteIdentifier,
    TlsCipherSuiteIdentifierAdmissionReturn, TlsKeyExchangeGroupIdentifier,
    TlsKeyExchangeGroupIdentifierAdmissionReturn, TlsPeerAuthenticationMode,
    TlsPeerAuthenticationModeAdmissionReturn,
};
use super::interface_error::KeyCommitmentError;

impl ReplayKeyingModeIdentifier {
    /// Complete ordered array of all three closed [`ReplayKeyingModeIdentifier`] variants.
    pub const ALL: [Self; 3] = [
        Self::IntentCounter,
        Self::VoucherIdentifier,
        Self::RotationCounter,
    ];

    /// Total canonical lowercase snake-case spelling for this replay-keying mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IntentCounter => "intent_counter",
            Self::VoucherIdentifier => "voucher_identifier",
            Self::RotationCounter => "rotation_counter",
        }
    }

    /// Admits boundary text into [`ReplayKeyingModeIdentifier`].
    pub fn try_from_name(name: &str) -> ReplayKeyingModeIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::ReplayKeyingMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IntentCounter => 1,
            Self::VoucherIdentifier => 2,
            Self::RotationCounter => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`ReplayKeyingModeIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> ReplayKeyingModeIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::ReplayKeyingMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ReplayKeyingModeIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> ReplayKeyingModeIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ReplayKeyingModeIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> ReplayKeyingModeIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DidVerificationMethodEncoding {
    /// Complete ordered array of both closed [`DidVerificationMethodEncoding`] variants.
    pub const ALL: [Self; 2] = [Self::JsonWebKeyAkp, Self::Multikey];

    /// Total canonical lowercase snake-case spelling for this DID verification-method encoding.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::JsonWebKeyAkp => "json_web_key_akp",
            Self::Multikey => "multikey",
        }
    }

    /// Admits boundary text into [`DidVerificationMethodEncoding`].
    pub fn try_from_name(name: &str) -> DidVerificationMethodEncodingAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::DidVerificationMethodEncoding,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::JsonWebKeyAkp => 1,
            Self::Multikey => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`DidVerificationMethodEncoding`].
    pub fn try_from_wire_code(wire_code: u8) -> DidVerificationMethodEncodingAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::DidVerificationMethodEncoding,
            wire_code,
        )
    }
}

impl TryFrom<&str> for DidVerificationMethodEncoding {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> DidVerificationMethodEncodingAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DidVerificationMethodEncoding {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> DidVerificationMethodEncodingAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DidKeyAgreementSuiteIdentifier {
    /// Complete ordered array of both closed [`DidKeyAgreementSuiteIdentifier`] variants.
    pub const ALL: [Self; 2] = [
        Self::ChainTorrentModuleLweEnvelopeKey2026,
        Self::MultikeyMlKem1024,
    ];

    /// Total canonical lowercase snake-case spelling for this DID key-agreement suite.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ChainTorrentModuleLweEnvelopeKey2026 => {
                "chaintorrent_module_lwe_envelope_key_2026"
            }
            Self::MultikeyMlKem1024 => "multikey_mlkem_1024",
        }
    }

    /// Returns the `W3C Controlled Identifiers v1.0` verification-method `type` property value.
    #[must_use]
    pub const fn did_type_value(self) -> &'static str {
        match self {
            Self::ChainTorrentModuleLweEnvelopeKey2026 => "ChainTorrentModuleLweEnvelopeKey2026",
            Self::MultikeyMlKem1024 => "Multikey",
        }
    }

    /// Admits boundary text into [`DidKeyAgreementSuiteIdentifier`].
    pub fn try_from_name(name: &str) -> DidKeyAgreementSuiteIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::DidKeyAgreementSuite,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ChainTorrentModuleLweEnvelopeKey2026 => 1,
            Self::MultikeyMlKem1024 => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`DidKeyAgreementSuiteIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> DidKeyAgreementSuiteIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::DidKeyAgreementSuite,
            wire_code,
        )
    }
}

impl TryFrom<&str> for DidKeyAgreementSuiteIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> DidKeyAgreementSuiteIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DidKeyAgreementSuiteIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> DidKeyAgreementSuiteIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TlsKeyExchangeGroupIdentifier {
    /// Complete ordered array of both closed [`TlsKeyExchangeGroupIdentifier`] variants in ascending `wire_code` order (`0x11EC`, `0x11ED`).
    pub const ALL: [Self; 2] = [Self::X25519MlKem768, Self::SecP384r1MlKem1024];

    /// Total canonical lowercase snake-case spelling for this TLS 1.3 hybrid group.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "x25519_mlkem768",
            Self::SecP384r1MlKem1024 => "secp384r1_mlkem1024",
        }
    }

    /// Admits boundary text into [`TlsKeyExchangeGroupIdentifier`].
    pub fn try_from_name(name: &str) -> TlsKeyExchangeGroupIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::TlsKeyExchangeGroup,
            name,
        )
    }

    /// Distinct nonzero `u16` IANA `NamedGroup` wire code (`0x11EC`, `0x11ED`).
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::X25519MlKem768 => TLS_GROUP_X25519_MLKEM768_CODE,
            Self::SecP384r1MlKem1024 => TLS_GROUP_SECP384R1_MLKEM1024_CODE,
        }
    }

    /// Admits a boundary `u16` wire code into [`TlsKeyExchangeGroupIdentifier`].
    pub fn try_from_wire_code(wire_code: u16) -> TlsKeyExchangeGroupIdentifierAdmissionReturn {
        admit_by_u16_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code,
        )
    }

    /// Returns `true` solely for Category 5 primary group [`TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024`] (`XA-11`).
    #[must_use]
    pub const fn is_category5_primary_capable(self) -> bool {
        match self {
            Self::X25519MlKem768 => false,
            Self::SecP384r1MlKem1024 => true,
        }
    }
}

impl TryFrom<&str> for TlsKeyExchangeGroupIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> TlsKeyExchangeGroupIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u16> for TlsKeyExchangeGroupIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: u16) -> TlsKeyExchangeGroupIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TlsCipherSuiteIdentifier {
    /// Complete ordered array of all closed [`TlsCipherSuiteIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::TlsAes256GcmSha384];

    /// Total canonical lowercase snake-case spelling for this TLS 1.3 cipher suite.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsAes256GcmSha384 => "tls_aes_256_gcm_sha384",
        }
    }

    /// Admits boundary text into [`TlsCipherSuiteIdentifier`].
    pub fn try_from_name(name: &str) -> TlsCipherSuiteIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::TlsCipherSuite,
            name,
        )
    }

    /// Distinct nonzero `u16` IANA `CipherSuite` wire code (`0x1302`).
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::TlsAes256GcmSha384 => TLS_CIPHER_SUITE_AES_256_GCM_SHA384_CODE,
        }
    }

    /// Admits a boundary `u16` wire code into [`TlsCipherSuiteIdentifier`].
    pub fn try_from_wire_code(wire_code: u16) -> TlsCipherSuiteIdentifierAdmissionReturn {
        admit_by_u16_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::TlsCipherSuite,
            wire_code,
        )
    }
}

impl TryFrom<&str> for TlsCipherSuiteIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> TlsCipherSuiteIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u16> for TlsCipherSuiteIdentifier {
    type Error = KeyCommitmentError;

    fn try_from(value: u16) -> TlsCipherSuiteIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TlsPeerAuthenticationMode {
    /// Complete ordered array of both closed [`TlsPeerAuthenticationMode`] variants.
    pub const ALL: [Self; 2] = [Self::PinnedPureMlDsa87, Self::WebPkiHybridChain];

    /// Total canonical lowercase snake-case spelling for this TLS peer-authentication mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PinnedPureMlDsa87 => "pinned_pure_ml_dsa_87",
            Self::WebPkiHybridChain => "webpki_hybrid_chain",
        }
    }

    /// Admits boundary text into [`TlsPeerAuthenticationMode`].
    pub fn try_from_name(name: &str) -> TlsPeerAuthenticationModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::TlsPeerAuthenticationMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PinnedPureMlDsa87 => 1,
            Self::WebPkiHybridChain => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`TlsPeerAuthenticationMode`].
    pub fn try_from_wire_code(wire_code: u8) -> TlsPeerAuthenticationModeAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::TlsPeerAuthenticationMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for TlsPeerAuthenticationMode {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> TlsPeerAuthenticationModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for TlsPeerAuthenticationMode {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> TlsPeerAuthenticationModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
