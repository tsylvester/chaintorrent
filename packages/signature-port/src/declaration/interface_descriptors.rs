//! Output form-inheritance descriptors and closed bounded `*FormDescriptor` types for [`super`].

use super::interface::{SignatureInheritedProperty, SignatureInputSlot, SignatureOperationKind};
use super::interface_error::SignatureDeclarationError;

/// Single inherited property entry mapping a [`SignatureInheritedProperty`] to its originating [`SignatureInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureSlotInheritance {
    /// Closed inherited property identifier.
    pub property: SignatureInheritedProperty,
    /// Originating named input slot supplying `property`.
    pub source_slot: SignatureInputSlot,
}

/// Output form-inheritance table declaring which properties an emitted product inherits from which input slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureOutputFormInheritance {
    /// Port operation (`Sign` or `Verify`) emitting the output form.
    pub operation: SignatureOperationKind,
    /// Strictly ascending `Ord` static slice of distinct [`SignatureSlotInheritance`] entries.
    pub inherited_fields: &'static [SignatureSlotInheritance],
}

/// Closed bounded form descriptor for [`super::SigningKeyProduct`] and [`super::SingleUseSigningMaterial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigningKeyFormDescriptor {
    /// `32`-byte `ML-DSA-87` identity seed (`"ml_dsa_87_identity_seed"`, `1_u8`).
    MlDsa87IdentitySeed,
    /// `4,896`-byte `ML-DSA-87` identity expanded signing key (`"ml_dsa_87_identity_expanded"`, `2_u8`).
    MlDsa87IdentityExpanded,
    /// `32`-byte `ML-DSA-87` post-quantum anchor seed (`"ml_dsa_87_pq_anchor_seed"`, `3_u8`).
    MlDsa87PqAnchorSeed,
    /// `4,896`-byte `ML-DSA-87` post-quantum anchor expanded signing key (`"ml_dsa_87_pq_anchor_expanded"`, `4_u8`).
    MlDsa87PqAnchorExpanded,
    /// `32`-byte `ML-DSA-65` identity seed (`"ml_dsa_65_identity_seed"`, `5_u8`).
    MlDsa65IdentitySeed,
    /// `4,032`-byte `ML-DSA-65` identity expanded signing key (`"ml_dsa_65_identity_expanded"`, `6_u8`).
    MlDsa65IdentityExpanded,
    /// `80`-byte `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite seed (`"composite_mldsa87_p384_seed"`, `7_u8`).
    CompositeMlDsa87P384Seed,
    /// `4,944`-byte `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite expanded signing key (`"composite_mldsa87_p384_expanded"`, `8_u8`).
    CompositeMlDsa87P384Expanded,
    /// `80`-byte `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite seed (`"composite_mldsa65_p384_seed"`, `9_u8`).
    CompositeMlDsa65P384Seed,
    /// `4,080`-byte `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite expanded signing key (`"composite_mldsa65_p384_expanded"`, `10_u8`).
    CompositeMlDsa65P384Expanded,
    /// `32`-byte `Ed25519` identity seed (`"ed25519_identity_seed"`, `11_u8`).
    Ed25519IdentitySeed,
    /// `32`-byte `secp256k1` identity scalar (`"secp256k1_identity_scalar"`, `12_u8`).
    Secp256k1IdentityScalar,
    /// `32`-byte `ECDSA-P256` identity scalar (`"ecdsa_p256_identity_scalar"`, `13_u8`).
    EcdsaP256IdentityScalar,
    /// `48`-byte `ECDSA-P384` identity scalar (`"ecdsa_p384_identity_scalar"`, `14_u8`).
    EcdsaP384IdentityScalar,
}

/// Two-arm boundary admission return type for [`SigningKeyFormDescriptor`].
pub type SigningKeyFormDescriptorAdmissionReturn =
    Result<SigningKeyFormDescriptor, SignatureDeclarationError>;

/// Closed bounded form descriptor for [`super::VerifyingKeyProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifyingKeyFormDescriptor {
    /// `ML-DSA-87` verifying-key form (`"verifying_key_ml_dsa_87"`, `1_u8`).
    MlDsa87,
    /// `ML-DSA-65` verifying-key form (`"verifying_key_ml_dsa_65"`, `2_u8`).
    MlDsa65,
    /// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` verifying-key form (`"verifying_key_composite_mldsa87_p384"`, `3_u8`).
    CompositeMlDsa87P384,
    /// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` verifying-key form (`"verifying_key_composite_mldsa65_p384"`, `4_u8`).
    CompositeMlDsa65P384,
    /// `Ed25519` verifying-key form (`"verifying_key_ed25519"`, `5_u8`).
    Ed25519,
    /// `secp256k1` verifying-key form (`"verifying_key_secp256k1"`, `6_u8`).
    Secp256k1,
    /// `ECDSA-P256` verifying-key form (`"verifying_key_p256"`, `7_u8`).
    EcdsaP256,
    /// `ECDSA-P384` verifying-key form (`"verifying_key_p384"`, `8_u8`).
    EcdsaP384,
}

/// Two-arm boundary admission return type for [`VerifyingKeyFormDescriptor`].
pub type VerifyingKeyFormDescriptorAdmissionReturn =
    Result<VerifyingKeyFormDescriptor, SignatureDeclarationError>;

/// Closed bounded `(SignatureLayerRole, SignatureContextPolicy)` form descriptor for [`super::SignatureMessageProduct`] (`CR-03`, `LC08`, `S40`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureMessageFormDescriptor {
    /// Handshake and content layer with mandatory non-empty `1..=255`-byte domain context (`"handshake_and_content_non_empty_context"`, `1_u8`).
    HandshakeAndContentNonEmptyContext,
    /// `W3C CID v1.0` / `RFC 9964` DID profile with external-standard `0`-byte context (`"did_rfc9964_empty_context"`, `2_u8`).
    DidRfc9964EmptyContext,
    /// Claim-voucher attestation layer with mandatory non-empty `1..=255`-byte domain context (`"claim_voucher_non_empty_context"`, `3_u8`).
    ClaimVoucherNonEmptyContext,
    /// `Base` chain account and signed-intent layer with mandatory non-empty `1..=255`-byte domain context (`"base_chain_explicit_context_intent"`, `4_u8`).
    BaseChainExplicitContextIntent,
    /// `Base` chain `EIP-712` digest signed-intent form with `0`-byte context restricted strictly to `secp256k1` (`"base_chain_eip712_digest_intent"`, `5_u8`).
    BaseChainEip712DigestIntent,
    /// `Chain_PQ` native `ML-DSA-87` signed-intent layer with mandatory non-empty `1..=255`-byte domain context (`"chain_pq_native_intent_non_empty_context"`, `6_u8`).
    ChainPqNativeIntentNonEmptyContext,
    /// `Chain_PQ` contract-signer PQ/hybrid intent layer with mandatory non-empty `1..=255`-byte domain context (`"chain_pq_contract_intent_non_empty_context"`, `7_u8`).
    ChainPqContractIntentNonEmptyContext,
    /// `pq_key_commitment` rotation and migration layer (`ML-DSA-87` only, `0` `secp256k1` authority) with mandatory non-empty `1..=255`-byte context (`"pq_anchor_rotation_non_empty_context"`, `8_u8`, `X33`).
    PqAnchorRotationNonEmptyContext,
    /// Upstream ingest attestation layer (`ECDSA-P256`/`ECDSA-P384` only) with external-standard `0`-byte context (`"upstream_ingest_empty_context"`, `9_u8`, `LC08`).
    UpstreamIngestEmptyContext,
    /// Upstream ingest attestation layer (`ECDSA-P256`/`ECDSA-P384` only) with mandatory non-empty `1..=255`-byte context (`"upstream_ingest_non_empty_context"`, `10_u8`, `LC08`).
    UpstreamIngestNonEmptyContext,
}

/// Two-arm boundary admission return type for [`SignatureMessageFormDescriptor`].
pub type SignatureMessageFormDescriptorAdmissionReturn =
    Result<SignatureMessageFormDescriptor, SignatureDeclarationError>;

/// Closed bounded form descriptor for [`super::DigitalSignatureProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigitalSignatureFormDescriptor {
    /// `ML-DSA-87` digital-signature form (`"digital_signature_ml_dsa_87"`, `1_u8`).
    MlDsa87,
    /// `ML-DSA-65` digital-signature form (`"digital_signature_ml_dsa_65"`, `2_u8`).
    MlDsa65,
    /// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` digital-signature form (`"digital_signature_composite_mldsa87_p384"`, `3_u8`).
    CompositeMlDsa87P384,
    /// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` digital-signature form (`"digital_signature_composite_mldsa65_p384"`, `4_u8`).
    CompositeMlDsa65P384,
    /// `Ed25519` digital-signature form (`"digital_signature_ed25519"`, `5_u8`).
    Ed25519,
    /// `secp256k1` digital-signature form (`"digital_signature_secp256k1"`, `6_u8`).
    Secp256k1,
    /// `ECDSA-P256` digital-signature form (`"digital_signature_p256"`, `7_u8`).
    EcdsaP256,
    /// `ECDSA-P384` digital-signature form (`"digital_signature_p384"`, `8_u8`).
    EcdsaP384,
}

/// Two-arm boundary admission return type for [`DigitalSignatureFormDescriptor`].
pub type DigitalSignatureFormDescriptorAdmissionReturn =
    Result<DigitalSignatureFormDescriptor, SignatureDeclarationError>;

/// Closed bounded form descriptor for [`super::SignatureVerificationProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureVerificationFormDescriptor {
    /// `ML-DSA-87` verification-receipt form (`"signature_verification_ml_dsa_87"`, `1_u8`).
    MlDsa87,
    /// `ML-DSA-65` verification-receipt form (`"signature_verification_ml_dsa_65"`, `2_u8`).
    MlDsa65,
    /// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` verification-receipt form (`"signature_verification_composite_mldsa87_p384"`, `3_u8`).
    CompositeMlDsa87P384,
    /// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` verification-receipt form (`"signature_verification_composite_mldsa65_p384"`, `4_u8`).
    CompositeMlDsa65P384,
    /// `Ed25519` verification-receipt form (`"signature_verification_ed25519"`, `5_u8`).
    Ed25519,
    /// `secp256k1` verification-receipt form (`"signature_verification_secp256k1"`, `6_u8`).
    Secp256k1,
    /// `ECDSA-P256` verification-receipt form (`"signature_verification_p256"`, `7_u8`).
    EcdsaP256,
    /// `ECDSA-P384` verification-receipt form (`"signature_verification_p384"`, `8_u8`).
    EcdsaP384,
}

/// Two-arm boundary admission return type for [`SignatureVerificationFormDescriptor`].
pub type SignatureVerificationFormDescriptorAdmissionReturn =
    Result<SignatureVerificationFormDescriptor, SignatureDeclarationError>;
