//! Validated recovery-bundle record constructors, read-only accessors, form-descriptor-only diagnostics, canonical binary AAD encoder, and deterministic JSON serializer for [`super`].

use std::fmt::{Debug, Display, Formatter};

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::error::RecoveryBundleRefusal;
use crate::settings::Argon2idParameterSet;

use super::interface::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleConstructorParams, MAX_CAIP2_CHAIN_ID_BYTES,
    MIN_CAIP2_CHAIN_ID_BYTES, RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES,
    RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES, RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES,
    RECOVERY_BUNDLE_NONCE_BYTES, RECOVERY_BUNDLE_PROVENANCE_CONTEXT, RECOVERY_BUNDLE_SALT_BYTES,
    RecoveryBundleAadHeader, RecoveryBundleAadHeaderConstructorParams, RecoveryBundleBindingStatus,
    RecoveryBundleCipherProfile, RecoveryBundleKdfParams, RecoveryBundleKdfProfile,
    RecoveryBundlePqProvenance, RecoveryBundlePqProvenanceConstructorParams,
    RecoveryBundleSecretMaterial, RecoveryBundleVersion, RecoveryUnlockSecret,
};

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0_u8)
}

pub(super) fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let high = usize::from(byte.checked_div(16_u8).unwrap_or(0_u8));
        let low = usize::from(byte.checked_rem(16_u8).unwrap_or(0_u8));
        if let Some(&d) = LOWERCASE_HEX_DIGITS.get(high) {
            out.push(char::from(d));
        }
        if let Some(&d) = LOWERCASE_HEX_DIGITS.get(low) {
            out.push(char::from(d));
        }
    }
    out
}

pub(super) fn is_valid_caip2_chain_id(chain_id: &str) -> bool {
    let len = chain_id.len();
    if !(MIN_CAIP2_CHAIN_ID_BYTES..=MAX_CAIP2_CHAIN_ID_BYTES).contains(&len) {
        return false;
    }
    if !chain_id
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return false;
    }
    let Some((namespace, reference)) = chain_id.split_once(':') else {
        return false;
    };
    !namespace.is_empty() && !reference.is_empty() && !reference.contains(':')
}

impl RecoveryBundleKdfParams {
    /// Constructs a validated `Argon2id` `v0x13` KDF parameter block enforcing non-zero salt.
    pub fn try_new_argon2id(
        params: Argon2idParameterSet,
        salt: [u8; RECOVERY_BUNDLE_SALT_BYTES],
    ) -> Result<Self, RecoveryBundleRefusal> {
        if is_all_zero(&salt) {
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        }
        Ok(Self::Argon2id { params, salt })
    }

    /// Constructs a validated `256`-bit `recovery_key_kmac256` KDF parameter block enforcing non-zero salt.
    pub fn try_new_recovery_key(
        salt: [u8; RECOVERY_BUNDLE_SALT_BYTES],
    ) -> Result<Self, RecoveryBundleRefusal> {
        if is_all_zero(&salt) {
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        }
        Ok(Self::RecoveryKeyKmac256 { salt })
    }

    /// Projects the closed [`RecoveryBundleKdfProfile`] identifier.
    #[must_use]
    pub const fn kdf_profile(&self) -> RecoveryBundleKdfProfile {
        match self {
            Self::Argon2id { .. } => RecoveryBundleKdfProfile::Argon2idV0x13,
            Self::RecoveryKeyKmac256 { .. } => RecoveryBundleKdfProfile::RecoveryKeyKmac256,
        }
    }

    /// Borrows the validated non-zero `32`-byte KDF salt.
    #[must_use]
    pub const fn salt(&self) -> &[u8; RECOVERY_BUNDLE_SALT_BYTES] {
        match self {
            Self::Argon2id { salt, .. } | Self::RecoveryKeyKmac256 { salt } => salt,
        }
    }
}

impl RecoveryBundlePqProvenance {
    /// Validates exact `ML-DSA-87` public key (`2_592` B) and signature (`4_627` B) widths and non-zero content.
    pub fn try_new(
        params: RecoveryBundlePqProvenanceConstructorParams,
    ) -> Result<Self, RecoveryBundleRefusal> {
        if params.mldsa87_public_key.len() != ML_DSA_87_PUBLIC_KEY_BYTES
            || is_all_zero(&params.mldsa87_public_key)
            || params.mldsa87_signature.len() != ML_DSA_87_SIGNATURE_BYTES
            || is_all_zero(&params.mldsa87_signature)
        {
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        }
        Ok(Self {
            mldsa87_public_key: params.mldsa87_public_key,
            mldsa87_signature: params.mldsa87_signature,
        })
    }

    /// Returns the fixed `ML-DSA-87` provenance signature scheme.
    #[must_use]
    pub const fn scheme(&self) -> SignatureSchemeId {
        SignatureSchemeId::MlDsa87
    }

    /// Returns the fixed `FIPS 204` provenance domain-separation context.
    #[must_use]
    pub const fn context(&self) -> &'static str {
        RECOVERY_BUNDLE_PROVENANCE_CONTEXT
    }

    /// Borrows the validated `2_592`-byte `ML-DSA-87` public key.
    #[must_use]
    pub fn mldsa87_public_key(&self) -> &[u8] {
        &self.mldsa87_public_key
    }

    /// Borrows the validated `4_627`-byte `ML-DSA-87` signature.
    #[must_use]
    pub fn mldsa87_signature(&self) -> &[u8] {
        &self.mldsa87_signature
    }
}

impl RecoveryBundleAadHeader {
    /// Validates all public AAD header fields and seals them behind private storage.
    pub fn try_new(
        params: RecoveryBundleAadHeaderConstructorParams,
    ) -> Result<Self, RecoveryBundleRefusal> {
        let expected_principal_len = match params.principal_id_form {
            PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
            PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
        };
        if params.principal_id.len() != expected_principal_len
            || is_all_zero(&params.principal_id)
            || !params.signing_scheme.is_admitted_for_handshake_binding()
            || !params
                .handshake_commitment_form
                .admits_scheme(params.signing_scheme)
            || is_all_zero(&params.handshake_commitment)
            || is_all_zero(&params.pq_anchor_commitment)
            || !is_valid_caip2_chain_id(&params.caip2_chain_id)
            || is_all_zero(params.kdf_params.salt())
            || is_all_zero(&params.nonce)
            || params.created_at_utc_secs == 0_u64
        {
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        }
        Ok(Self {
            bundle_version: params.bundle_version,
            principal_id_form: params.principal_id_form,
            principal_id: params.principal_id,
            signing_scheme: params.signing_scheme,
            handshake_commitment_form: params.handshake_commitment_form,
            handshake_commitment: params.handshake_commitment,
            pq_anchor_commitment_form: params.pq_anchor_commitment_form,
            pq_anchor_commitment: params.pq_anchor_commitment,
            caip2_chain_id: params.caip2_chain_id,
            binding_status_at_backup: params.binding_status_at_backup,
            has_publisher_derivation_seed: params.has_publisher_derivation_seed,
            kdf_params: params.kdf_params,
            cipher_profile: params.cipher_profile,
            nonce: params.nonce,
            created_at_utc_secs: params.created_at_utc_secs,
        })
    }

    /// Returns the bundle schema version (`V1`).
    #[must_use]
    pub const fn bundle_version(&self) -> RecoveryBundleVersion {
        self.bundle_version
    }

    /// Returns the principal identifier form descriptor.
    #[must_use]
    pub const fn principal_id_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_id_form
    }

    /// Borrows the validated non-zero principal identifier bytes.
    #[must_use]
    pub fn principal_id(&self) -> &[u8] {
        &self.principal_id
    }

    /// Returns the handshake signing scheme identifier.
    #[must_use]
    pub const fn signing_scheme(&self) -> SignatureSchemeId {
        self.signing_scheme
    }

    /// Returns the handshake key-commitment form descriptor.
    #[must_use]
    pub const fn handshake_commitment_form(&self) -> HandshakeKeyCommitmentFormDescriptor {
        self.handshake_commitment_form
    }

    /// Borrows the non-zero `64`-byte handshake key commitment.
    #[must_use]
    pub const fn handshake_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.handshake_commitment
    }

    /// Returns the post-quantum anchor key-commitment form descriptor.
    #[must_use]
    pub const fn pq_anchor_commitment_form(&self) -> PqKeyCommitmentFormDescriptor {
        self.pq_anchor_commitment_form
    }

    /// Borrows the non-zero `64`-byte `ML-DSA-87` post-quantum anchor commitment.
    #[must_use]
    pub const fn pq_anchor_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.pq_anchor_commitment
    }

    /// Borrows the validated CAIP-2 chain identifier string.
    #[must_use]
    pub fn caip2_chain_id(&self) -> &str {
        &self.caip2_chain_id
    }

    /// Returns the account binding status at backup export.
    #[must_use]
    pub const fn binding_status_at_backup(&self) -> RecoveryBundleBindingStatus {
        self.binding_status_at_backup
    }

    /// Returns whether the encrypted plaintext includes a `32`-byte `publisher_derivation_seed`.
    #[must_use]
    pub const fn has_publisher_derivation_seed(&self) -> bool {
        self.has_publisher_derivation_seed
    }

    /// Returns the validated KDF parameter block.
    #[must_use]
    pub const fn kdf_params(&self) -> RecoveryBundleKdfParams {
        self.kdf_params
    }

    /// Returns the closed AEAD + key-commitment cipher profile.
    #[must_use]
    pub const fn cipher_profile(&self) -> RecoveryBundleCipherProfile {
        self.cipher_profile
    }

    /// Borrows the non-zero `12`-byte `AES-256-GCM` nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; RECOVERY_BUNDLE_NONCE_BYTES] {
        &self.nonce
    }

    /// Returns the non-zero UTC creation timestamp in Unix seconds.
    #[must_use]
    pub const fn created_at_utc_secs(&self) -> u64 {
        self.created_at_utc_secs
    }
}

impl AdmittedRecoveryBundle {
    /// Validates `key_commitment` and `ciphertext` width against `header` and seals the bundle.
    pub fn try_new(
        params: AdmittedRecoveryBundleConstructorParams,
    ) -> Result<Self, RecoveryBundleRefusal> {
        let expected_ct_len = if params.header.has_publisher_derivation_seed() {
            RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
        } else {
            RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES
        };
        if is_all_zero(&params.key_commitment) || params.ciphertext.len() != expected_ct_len {
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        }
        Ok(Self {
            header: params.header,
            key_commitment: params.key_commitment,
            ciphertext: params.ciphertext,
            pq_provenance: params.pq_provenance,
        })
    }

    /// Borrows the validated public AAD header.
    #[must_use]
    pub const fn header(&self) -> &RecoveryBundleAadHeader {
        &self.header
    }

    /// Borrows the non-zero `32`-byte `CMT-4` key commitment.
    #[must_use]
    pub const fn key_commitment(&self) -> &[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES] {
        &self.key_commitment
    }

    /// Borrows the validated `AES-256-GCM` ciphertext + tag bytes.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Borrows the optional validated pre-KDF `ML-DSA-87` provenance block.
    #[must_use]
    pub const fn pq_provenance(&self) -> Option<&RecoveryBundlePqProvenance> {
        self.pq_provenance.as_ref()
    }
}

impl Debug for RecoveryBundleSecretMaterial {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryBundleSecretMaterial")
            .field("holder_seed", &self.holder_seed.form_descriptor())
            .field(
                "publisher_derivation_seed",
                &self
                    .publisher_derivation_seed
                    .as_ref()
                    .map(|s| s.form_descriptor()),
            )
            .finish()
    }
}

impl Display for RecoveryBundleSecretMaterial {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.publisher_derivation_seed {
            Some(pub_seed) => write!(
                f,
                "RecoveryBundleSecretMaterial({}, {})",
                self.holder_seed.form_descriptor(),
                pub_seed.form_descriptor()
            ),
            None => write!(
                f,
                "RecoveryBundleSecretMaterial({})",
                self.holder_seed.form_descriptor()
            ),
        }
    }
}

impl Debug for RecoveryUnlockSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase(secret) => f
                .debug_tuple("Passphrase")
                .field(&secret.form_descriptor())
                .finish(),
            Self::RecoveryKey256(secret) => f
                .debug_tuple("RecoveryKey256")
                .field(&secret.form_descriptor())
                .finish(),
        }
    }
}

impl Display for RecoveryUnlockSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase(secret) => {
                write!(
                    f,
                    "RecoveryUnlockSecret::Passphrase({})",
                    secret.form_descriptor()
                )
            }
            Self::RecoveryKey256(secret) => write!(
                f,
                "RecoveryUnlockSecret::RecoveryKey256({})",
                secret.form_descriptor()
            ),
        }
    }
}
