//! Implementations of [`SigningKeyFormDescriptor`] and [`VerifyingKeyFormDescriptor`] (`S40`, `X33`).

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::key_commitment::{
    COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES, COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ED25519_PUBLIC_KEY_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES,
    SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES, SECP256K1_RAW_PUBLIC_KEY_BYTES,
    SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId,
};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    COMPOSITE_MLDSA65_P384_EXPANDED_SIGNING_KEY_BYTES,
    COMPOSITE_MLDSA87_P384_EXPANDED_SIGNING_KEY_BYTES, COMPOSITE_P384_SEED_SIGNING_KEY_BYTES,
    ECDSA_P256_SIGNING_KEY_BYTES, ECDSA_P384_SIGNING_KEY_BYTES, ED25519_SIGNING_KEY_BYTES,
    ML_DSA_65_EXPANDED_SIGNING_KEY_BYTES, ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES,
    ML_DSA_SEED_SIGNING_KEY_BYTES, SECP256K1_SIGNING_KEY_BYTES, SignatureByteWidthBounds,
    SignatureDeclarationDomain, SignatureKeyUsageIsolation, SigningKeyFormDescriptor,
    SigningKeyFormDescriptorAdmissionReturn, VerifyingKeyFormDescriptor,
    VerifyingKeyFormDescriptorAdmissionReturn,
};
use super::interface_error::SignatureDeclarationError;

const SK_ENCODED_SEED_32: usize = 105;
const SK_ENCODED_MLDSA87_EXP: usize = 4_969;
const SK_ENCODED_MLDSA65_EXP: usize = 4_105;
const SK_ENCODED_COMP_SEED: usize = 281;
const SK_ENCODED_COMP87_EXP: usize = 5_145;
const SK_ENCODED_COMP65_EXP: usize = 4_281;
const SK_ENCODED_P384_SCALAR: usize = 121;

const VK_MAX_MLDSA87: usize = 2_665;
const VK_MAX_MLDSA65: usize = 2_025;
const VK_MAX_COMP87: usize = 2_890;
const VK_MAX_COMP65: usize = 2_250;
const VK_MAX_ED25519: usize = 105;
const VK_MAX_SECP256K1: usize = 138;
const VK_MAX_P256: usize = 138;
const VK_MAX_P384: usize = 170;

impl SigningKeyFormDescriptor {
    /// Complete ordered array of all fourteen closed [`SigningKeyFormDescriptor`] variants.
    pub const ALL: [Self; 14] = [
        Self::MlDsa87IdentitySeed,
        Self::MlDsa87IdentityExpanded,
        Self::MlDsa87PqAnchorSeed,
        Self::MlDsa87PqAnchorExpanded,
        Self::MlDsa65IdentitySeed,
        Self::MlDsa65IdentityExpanded,
        Self::CompositeMlDsa87P384Seed,
        Self::CompositeMlDsa87P384Expanded,
        Self::CompositeMlDsa65P384Seed,
        Self::CompositeMlDsa65P384Expanded,
        Self::Ed25519IdentitySeed,
        Self::Secp256k1IdentityScalar,
        Self::EcdsaP256IdentityScalar,
        Self::EcdsaP384IdentityScalar,
    ];

    /// Total canonical lowercase snake-case spelling for this signing-key form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87IdentitySeed => "ml_dsa_87_identity_seed",
            Self::MlDsa87IdentityExpanded => "ml_dsa_87_identity_expanded",
            Self::MlDsa87PqAnchorSeed => "ml_dsa_87_pq_anchor_seed",
            Self::MlDsa87PqAnchorExpanded => "ml_dsa_87_pq_anchor_expanded",
            Self::MlDsa65IdentitySeed => "ml_dsa_65_identity_seed",
            Self::MlDsa65IdentityExpanded => "ml_dsa_65_identity_expanded",
            Self::CompositeMlDsa87P384Seed => "composite_mldsa87_p384_seed",
            Self::CompositeMlDsa87P384Expanded => "composite_mldsa87_p384_expanded",
            Self::CompositeMlDsa65P384Seed => "composite_mldsa65_p384_seed",
            Self::CompositeMlDsa65P384Expanded => "composite_mldsa65_p384_expanded",
            Self::Ed25519IdentitySeed => "ed25519_identity_seed",
            Self::Secp256k1IdentityScalar => "secp256k1_identity_scalar",
            Self::EcdsaP256IdentityScalar => "ecdsa_p256_identity_scalar",
            Self::EcdsaP384IdentityScalar => "ecdsa_p384_identity_scalar",
        }
    }

    /// Admits boundary text into its owning [`SigningKeyFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> SigningKeyFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::SigningKeyForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlDsa87IdentitySeed => 1,
            Self::MlDsa87IdentityExpanded => 2,
            Self::MlDsa87PqAnchorSeed => 3,
            Self::MlDsa87PqAnchorExpanded => 4,
            Self::MlDsa65IdentitySeed => 5,
            Self::MlDsa65IdentityExpanded => 6,
            Self::CompositeMlDsa87P384Seed => 7,
            Self::CompositeMlDsa87P384Expanded => 8,
            Self::CompositeMlDsa65P384Seed => 9,
            Self::CompositeMlDsa65P384Expanded => 10,
            Self::Ed25519IdentitySeed => 11,
            Self::Secp256k1IdentityScalar => 12,
            Self::EcdsaP256IdentityScalar => 13,
            Self::EcdsaP384IdentityScalar => 14,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SigningKeyFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SigningKeyFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::SigningKeyForm,
            wire_code,
        )
    }

    /// Projects the inclusive `[min_bytes, max_bytes]` signing-key byte-width bounds for `scheme_id`.
    #[must_use]
    pub const fn signing_key_byte_bounds_for_scheme(
        scheme_id: SignatureSchemeId,
    ) -> SignatureByteWidthBounds {
        match scheme_id {
            SignatureSchemeId::MlDsa87 => SignatureByteWidthBounds {
                min_bytes: ML_DSA_SEED_SIGNING_KEY_BYTES,
                max_bytes: ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES,
            },
            SignatureSchemeId::MlDsa65 => SignatureByteWidthBounds {
                min_bytes: ML_DSA_SEED_SIGNING_KEY_BYTES,
                max_bytes: ML_DSA_65_EXPANDED_SIGNING_KEY_BYTES,
            },
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => SignatureByteWidthBounds {
                min_bytes: COMPOSITE_P384_SEED_SIGNING_KEY_BYTES,
                max_bytes: COMPOSITE_MLDSA87_P384_EXPANDED_SIGNING_KEY_BYTES,
            },
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => SignatureByteWidthBounds {
                min_bytes: COMPOSITE_P384_SEED_SIGNING_KEY_BYTES,
                max_bytes: COMPOSITE_MLDSA65_P384_EXPANDED_SIGNING_KEY_BYTES,
            },
            SignatureSchemeId::Ed25519 => SignatureByteWidthBounds {
                min_bytes: ED25519_SIGNING_KEY_BYTES,
                max_bytes: ED25519_SIGNING_KEY_BYTES,
            },
            SignatureSchemeId::Secp256k1 => SignatureByteWidthBounds {
                min_bytes: SECP256K1_SIGNING_KEY_BYTES,
                max_bytes: SECP256K1_SIGNING_KEY_BYTES,
            },
            SignatureSchemeId::EcdsaP256 => SignatureByteWidthBounds {
                min_bytes: ECDSA_P256_SIGNING_KEY_BYTES,
                max_bytes: ECDSA_P256_SIGNING_KEY_BYTES,
            },
            SignatureSchemeId::EcdsaP384 => SignatureByteWidthBounds {
                min_bytes: ECDSA_P384_SIGNING_KEY_BYTES,
                max_bytes: ECDSA_P384_SIGNING_KEY_BYTES,
            },
        }
    }

    /// Returns `true` if and only if `byte_length` matches one of `scheme_id`'s discrete canonical seed, expanded-key, or scalar widths.
    #[must_use]
    pub const fn admits_signing_key_byte_length_for_scheme(
        scheme_id: SignatureSchemeId,
        byte_length: usize,
    ) -> bool {
        match scheme_id {
            SignatureSchemeId::MlDsa87 => {
                byte_length == ML_DSA_SEED_SIGNING_KEY_BYTES
                    || byte_length == ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES
            }
            SignatureSchemeId::MlDsa65 => {
                byte_length == ML_DSA_SEED_SIGNING_KEY_BYTES
                    || byte_length == ML_DSA_65_EXPANDED_SIGNING_KEY_BYTES
            }
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
                byte_length == COMPOSITE_P384_SEED_SIGNING_KEY_BYTES
                    || byte_length == COMPOSITE_MLDSA87_P384_EXPANDED_SIGNING_KEY_BYTES
            }
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
                byte_length == COMPOSITE_P384_SEED_SIGNING_KEY_BYTES
                    || byte_length == COMPOSITE_MLDSA65_P384_EXPANDED_SIGNING_KEY_BYTES
            }
            SignatureSchemeId::Ed25519 => byte_length == ED25519_SIGNING_KEY_BYTES,
            SignatureSchemeId::Secp256k1 => byte_length == SECP256K1_SIGNING_KEY_BYTES,
            SignatureSchemeId::EcdsaP256 => byte_length == ECDSA_P256_SIGNING_KEY_BYTES,
            SignatureSchemeId::EcdsaP384 => byte_length == ECDSA_P384_SIGNING_KEY_BYTES,
        }
    }

    /// Returns the cryptographic [`SignatureSchemeId`] owned by this signing-key form.
    #[must_use]
    pub const fn scheme_id(self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87IdentitySeed
            | Self::MlDsa87IdentityExpanded
            | Self::MlDsa87PqAnchorSeed
            | Self::MlDsa87PqAnchorExpanded => SignatureSchemeId::MlDsa87,
            Self::MlDsa65IdentitySeed | Self::MlDsa65IdentityExpanded => SignatureSchemeId::MlDsa65,
            Self::CompositeMlDsa87P384Seed | Self::CompositeMlDsa87P384Expanded => {
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            }
            Self::CompositeMlDsa65P384Seed | Self::CompositeMlDsa65P384Expanded => {
                SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
            }
            Self::Ed25519IdentitySeed => SignatureSchemeId::Ed25519,
            Self::Secp256k1IdentityScalar => SignatureSchemeId::Secp256k1,
            Self::EcdsaP256IdentityScalar => SignatureSchemeId::EcdsaP256,
            Self::EcdsaP384IdentityScalar => SignatureSchemeId::EcdsaP384,
        }
    }

    /// Returns [`SecretMaterialKind::PostQuantumAnchorKey`] on PQ-anchor forms and [`SecretMaterialKind::IdentitySigningKey`] on all identity forms.
    #[must_use]
    pub const fn material_kind(self) -> SecretMaterialKind {
        match self {
            Self::MlDsa87PqAnchorSeed | Self::MlDsa87PqAnchorExpanded => {
                SecretMaterialKind::PostQuantumAnchorKey
            }
            Self::MlDsa87IdentitySeed
            | Self::MlDsa87IdentityExpanded
            | Self::MlDsa65IdentitySeed
            | Self::MlDsa65IdentityExpanded
            | Self::CompositeMlDsa87P384Seed
            | Self::CompositeMlDsa87P384Expanded
            | Self::CompositeMlDsa65P384Seed
            | Self::CompositeMlDsa65P384Expanded
            | Self::Ed25519IdentitySeed
            | Self::Secp256k1IdentityScalar
            | Self::EcdsaP256IdentityScalar
            | Self::EcdsaP384IdentityScalar => SecretMaterialKind::IdentitySigningKey,
        }
    }

    /// Returns the [`SignatureKeyUsageIsolation`] mode for `self.scheme_id()` (`S40`).
    #[must_use]
    pub const fn usage_isolation(self) -> SignatureKeyUsageIsolation {
        SignatureKeyUsageIsolation::for_scheme(self.scheme_id())
    }

    /// Returns the exact raw private-key byte length of this form.
    #[must_use]
    pub const fn key_byte_length(self) -> usize {
        match self {
            Self::MlDsa87IdentitySeed | Self::MlDsa87PqAnchorSeed | Self::MlDsa65IdentitySeed => {
                ML_DSA_SEED_SIGNING_KEY_BYTES
            }
            Self::MlDsa87IdentityExpanded | Self::MlDsa87PqAnchorExpanded => {
                ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES
            }
            Self::MlDsa65IdentityExpanded => ML_DSA_65_EXPANDED_SIGNING_KEY_BYTES,
            Self::CompositeMlDsa87P384Seed | Self::CompositeMlDsa65P384Seed => {
                COMPOSITE_P384_SEED_SIGNING_KEY_BYTES
            }
            Self::CompositeMlDsa87P384Expanded => COMPOSITE_MLDSA87_P384_EXPANDED_SIGNING_KEY_BYTES,
            Self::CompositeMlDsa65P384Expanded => COMPOSITE_MLDSA65_P384_EXPANDED_SIGNING_KEY_BYTES,
            Self::Ed25519IdentitySeed => ED25519_SIGNING_KEY_BYTES,
            Self::Secp256k1IdentityScalar => SECP256K1_SIGNING_KEY_BYTES,
            Self::EcdsaP256IdentityScalar => ECDSA_P256_SIGNING_KEY_BYTES,
            Self::EcdsaP384IdentityScalar => ECDSA_P384_SIGNING_KEY_BYTES,
        }
    }

    /// Returns the exact `V1`-versioned canonical frame byte length wrapped inside `SecretWrapper` custody.
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        match self {
            Self::MlDsa87IdentitySeed
            | Self::MlDsa87PqAnchorSeed
            | Self::MlDsa65IdentitySeed
            | Self::Ed25519IdentitySeed
            | Self::Secp256k1IdentityScalar
            | Self::EcdsaP256IdentityScalar => SK_ENCODED_SEED_32,
            Self::MlDsa87IdentityExpanded | Self::MlDsa87PqAnchorExpanded => SK_ENCODED_MLDSA87_EXP,
            Self::MlDsa65IdentityExpanded => SK_ENCODED_MLDSA65_EXP,
            Self::CompositeMlDsa87P384Seed | Self::CompositeMlDsa65P384Seed => SK_ENCODED_COMP_SEED,
            Self::CompositeMlDsa87P384Expanded => SK_ENCODED_COMP87_EXP,
            Self::CompositeMlDsa65P384Expanded => SK_ENCODED_COMP65_EXP,
            Self::EcdsaP384IdentityScalar => SK_ENCODED_P384_SCALAR,
        }
    }

    /// Returns the [`SecretFormDescriptor`] governing `SigningKeyView::signing_key_material`.
    #[must_use]
    pub const fn raw_key_secret_form_descriptor(self) -> SecretFormDescriptor {
        let declared_byte_length = self.key_byte_length();
        match self {
            Self::MlDsa87PqAnchorSeed | Self::MlDsa87PqAnchorExpanded => {
                SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length,
                }
            }
            Self::MlDsa87IdentitySeed
            | Self::MlDsa87IdentityExpanded
            | Self::MlDsa65IdentitySeed
            | Self::MlDsa65IdentityExpanded
            | Self::CompositeMlDsa87P384Seed
            | Self::CompositeMlDsa87P384Expanded
            | Self::CompositeMlDsa65P384Seed
            | Self::CompositeMlDsa65P384Expanded
            | Self::Ed25519IdentitySeed
            | Self::Secp256k1IdentityScalar
            | Self::EcdsaP256IdentityScalar
            | Self::EcdsaP384IdentityScalar => SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length,
            },
        }
    }

    /// Returns the [`SecretFormDescriptor`] governing [`super::SigningKeyProduct`]'s private encoded frame wrapper.
    #[must_use]
    pub const fn secret_form_descriptor(self) -> SecretFormDescriptor {
        let declared_byte_length = self.encoded_byte_length();
        match self {
            Self::MlDsa87PqAnchorSeed | Self::MlDsa87PqAnchorExpanded => {
                SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length,
                }
            }
            Self::MlDsa87IdentitySeed
            | Self::MlDsa87IdentityExpanded
            | Self::MlDsa65IdentitySeed
            | Self::MlDsa65IdentityExpanded
            | Self::CompositeMlDsa87P384Seed
            | Self::CompositeMlDsa87P384Expanded
            | Self::CompositeMlDsa65P384Seed
            | Self::CompositeMlDsa65P384Expanded
            | Self::Ed25519IdentitySeed
            | Self::Secp256k1IdentityScalar
            | Self::EcdsaP256IdentityScalar
            | Self::EcdsaP384IdentityScalar => SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length,
            },
        }
    }

    /// Returns `SingleUseFormDescriptor::Unscoped` wrapping `self.secret_form_descriptor()`.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor {
        SingleUseFormDescriptor::Unscoped {
            secret_form: self.secret_form_descriptor(),
        }
    }
}

impl TryFrom<&str> for SigningKeyFormDescriptor {
    type Error = SignatureDeclarationError;

    fn try_from(value: &str) -> SigningKeyFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SigningKeyFormDescriptor {
    type Error = SignatureDeclarationError;

    fn try_from(value: u8) -> SigningKeyFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl VerifyingKeyFormDescriptor {
    /// Complete ordered array of all eight closed [`VerifyingKeyFormDescriptor`] variants.
    pub const ALL: [Self; 8] = [
        Self::MlDsa87,
        Self::MlDsa65,
        Self::CompositeMlDsa87P384,
        Self::CompositeMlDsa65P384,
        Self::Ed25519,
        Self::Secp256k1,
        Self::EcdsaP256,
        Self::EcdsaP384,
    ];

    /// Total canonical lowercase snake-case spelling for this verifying-key form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "verifying_key_ml_dsa_87",
            Self::MlDsa65 => "verifying_key_ml_dsa_65",
            Self::CompositeMlDsa87P384 => "verifying_key_composite_mldsa87_p384",
            Self::CompositeMlDsa65P384 => "verifying_key_composite_mldsa65_p384",
            Self::Ed25519 => "verifying_key_ed25519",
            Self::Secp256k1 => "verifying_key_secp256k1",
            Self::EcdsaP256 => "verifying_key_p256",
            Self::EcdsaP384 => "verifying_key_p384",
        }
    }

    /// Admits boundary text into its owning [`VerifyingKeyFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> VerifyingKeyFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::VerifyingKeyForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlDsa87 => 1,
            Self::MlDsa65 => 2,
            Self::CompositeMlDsa87P384 => 3,
            Self::CompositeMlDsa65P384 => 4,
            Self::Ed25519 => 5,
            Self::Secp256k1 => 6,
            Self::EcdsaP256 => 7,
            Self::EcdsaP384 => 8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`VerifyingKeyFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> VerifyingKeyFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::VerifyingKeyForm,
            wire_code,
        )
    }

    /// Maps `scheme_id` onto its unique [`VerifyingKeyFormDescriptor`].
    #[must_use]
    pub const fn for_scheme(scheme_id: SignatureSchemeId) -> Self {
        match scheme_id {
            SignatureSchemeId::MlDsa87 => Self::MlDsa87,
            SignatureSchemeId::MlDsa65 => Self::MlDsa65,
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => Self::CompositeMlDsa87P384,
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => Self::CompositeMlDsa65P384,
            SignatureSchemeId::Ed25519 => Self::Ed25519,
            SignatureSchemeId::Secp256k1 => Self::Secp256k1,
            SignatureSchemeId::EcdsaP256 => Self::EcdsaP256,
            SignatureSchemeId::EcdsaP384 => Self::EcdsaP384,
        }
    }

    /// Returns the cryptographic [`SignatureSchemeId`] owned by this verifying-key form.
    #[must_use]
    pub const fn scheme_id(self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87 => SignatureSchemeId::MlDsa87,
            Self::MlDsa65 => SignatureSchemeId::MlDsa65,
            Self::CompositeMlDsa87P384 => SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            Self::CompositeMlDsa65P384 => SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            Self::Ed25519 => SignatureSchemeId::Ed25519,
            Self::Secp256k1 => SignatureSchemeId::Secp256k1,
            Self::EcdsaP256 => SignatureSchemeId::EcdsaP256,
            Self::EcdsaP384 => SignatureSchemeId::EcdsaP384,
        }
    }

    /// Returns the [`SignatureKeyUsageIsolation`] mode for `self.scheme_id()` (`S40`).
    #[must_use]
    pub const fn usage_isolation(self) -> SignatureKeyUsageIsolation {
        SignatureKeyUsageIsolation::for_scheme(self.scheme_id())
    }

    /// Projects `self.scheme_id().public_key_byte_bounds()` into [`SignatureByteWidthBounds`].
    #[must_use]
    pub const fn public_key_byte_bounds(self) -> SignatureByteWidthBounds {
        let bounds = self.scheme_id().public_key_byte_bounds();
        SignatureByteWidthBounds {
            min_bytes: bounds.min_bytes,
            max_bytes: bounds.max_bytes,
        }
    }

    /// Returns `true` if and only if `byte_length` matches a discrete canonical public-key or curve-point width of `self`.
    #[must_use]
    pub const fn admits_public_key_byte_length(self, byte_length: usize) -> bool {
        match self {
            Self::MlDsa87 => byte_length == ML_DSA_87_PUBLIC_KEY_BYTES,
            Self::MlDsa65 => byte_length == ML_DSA_65_PUBLIC_KEY_BYTES,
            Self::CompositeMlDsa87P384 => byte_length == COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
            Self::CompositeMlDsa65P384 => byte_length == COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
            Self::Ed25519 => byte_length == ED25519_PUBLIC_KEY_BYTES,
            Self::Secp256k1 => {
                byte_length == SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES
                    || byte_length == SECP256K1_RAW_PUBLIC_KEY_BYTES
                    || byte_length == SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES
            }
            Self::EcdsaP256 => {
                byte_length == ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES
                    || byte_length == ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES
            }
            Self::EcdsaP384 => {
                byte_length == ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES
                    || byte_length == ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES
            }
        }
    }

    /// Returns the maximum `V1`-versioned canonical encoded byte length of [`super::VerifyingKeyProduct`] under `self`.
    #[must_use]
    pub const fn max_encoded_bytes(self) -> usize {
        match self {
            Self::MlDsa87 => VK_MAX_MLDSA87,
            Self::MlDsa65 => VK_MAX_MLDSA65,
            Self::CompositeMlDsa87P384 => VK_MAX_COMP87,
            Self::CompositeMlDsa65P384 => VK_MAX_COMP65,
            Self::Ed25519 => VK_MAX_ED25519,
            Self::Secp256k1 => VK_MAX_SECP256K1,
            Self::EcdsaP256 => VK_MAX_P256,
            Self::EcdsaP384 => VK_MAX_P384,
        }
    }
}

impl TryFrom<&str> for VerifyingKeyFormDescriptor {
    type Error = SignatureDeclarationError;

    fn try_from(value: &str) -> VerifyingKeyFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for VerifyingKeyFormDescriptor {
    type Error = SignatureDeclarationError;

    fn try_from(value: u8) -> VerifyingKeyFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
