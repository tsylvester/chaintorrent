//! Public constants, closed identifiers, validated bundle records, secret carriers, narrow dependency bundles, parameter/output types, and return/future aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::settings::{ARGON2ID_SALT_BYTE_LENGTH, Argon2idParameterSet};

pub use super::interface_ops::{
    AdmittedRecoveryBundleReturn, GenerateRecoverySecretFuture, GenerateRecoverySecretParams,
    GenerateRecoverySecretReturn, RecoveryBundleBytesReturn, RecoveryBundleDecryptFramingReturn,
    RecoveryBundleProvenanceDeps, RecoveryBundleSealDeps, RecoveryBundleSealFuture,
    RecoveryBundleSealKdfSelection, RecoveryBundleSealReturn, RecoveryBundleUnsealDeps,
    RecoveryBundleUnsealReturn, RecoveryBundleVerifyProvenanceFuture,
    RecoveryBundleVerifyProvenanceReturn, RecoveryPassphraseEvaluation,
    RecoveryPassphraseEvaluationReturn, SealProvenanceSigningParams, SealRecoveryBundleParams,
    SealedRecoveryBundleOutput, UnsealRecoveryBundleParams, VerifyBundleProvenanceParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_ops::{
    MalformedRecoveryBundleDecryptFramingStrategy, MalformedRecoveryBundleJsonStrategy,
    RecoveryBundleDecryptFramingRegressionCase, RecoveryBundleParseRegressionCase,
    ValidRecoveryBundleJsonStrategy,
};

/// `32 KiB` pre-parse ceiling on untrusted `.ctrecovery.json` `v1` JSON bytes (`XA-01`).
pub const MAX_RECOVERY_BUNDLE_JSON_BYTES: usize = 32_768;
/// Maximum JSON container nesting depth enclosing top-level, `kdf_params`, and `pq_provenance` (`XA-01`).
pub const MAX_RECOVERY_BUNDLE_JSON_DEPTH: usize = 4;
/// Maximum total visited JSON object keys across an untrusted `.ctrecovery.json` document (`XA-01`).
pub const MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT: usize = 64;
/// Minimum CAIP-2 `<namespace>:<reference>` chain identifier byte length (`3`).
pub const MIN_CAIP2_CHAIN_ID_BYTES: usize = 3;
/// Maximum CAIP-2 `<namespace>:<reference>` chain identifier byte length (`128`).
pub const MAX_CAIP2_CHAIN_ID_BYTES: usize = 128;

/// Canonical binary AAD domain prefix (`25` B, `IW-05`, `CR-07`).
pub const RECOVERY_BUNDLE_AAD_DOMAIN_TAG: &[u8] = b"CT-RECOVERY-BUNDLE-AAD-V1";
/// `FIPS 204` `ML-DSA-87` provenance signature context (`31` B, `1..=255`, `IW-05`, `X33`).
pub const RECOVERY_BUNDLE_PROVENANCE_CONTEXT: &str = "chaintorrent.recovery-bundle.v1";
/// Non-empty `hashing-port` `DomainSeparated` tag isolating pre-KDF provenance transcript digests.
pub const RECOVERY_BUNDLE_PROVENANCE_DIGEST_DOMAIN: &[u8] = b"CT-RECOVERY-BUNDLE-PROVENANCE-V1";
/// `KMAC256` custom domain label for `256`-bit recovery-key master IKM derivation.
pub const RECOVERY_KEY_MASTER_KDF_LABEL: &str = "chaintorrent.recovery-bundle.master.v1";
/// `KMAC256` custom domain label for `AES-256-GCM` AEAD key derivation.
pub const RECOVERY_BUNDLE_AEAD_KEY_LABEL: &str = "chaintorrent.recovery-bundle.aead-key.v1";
/// `KMAC256` custom domain label for constant-time `CMT-4` key-commitment derivation.
pub const RECOVERY_BUNDLE_CMT4_LABEL: &str = "chaintorrent.recovery-bundle.cmt4-key-commitment.v1";

/// Salt byte length (`32`, matching `ARGON2ID_SALT_BYTE_LENGTH`).
pub const RECOVERY_BUNDLE_SALT_BYTES: usize = ARGON2ID_SALT_BYTE_LENGTH;
/// `256`-bit recovery key byte length (`32`, `128`-bit PQ Grover margin).
pub const RECOVERY_KEY_BYTES: usize = 32;
/// Master IKM byte length (`32`).
pub const RECOVERY_BUNDLE_MASTER_KEY_BYTES: usize = 32;
/// `AES-256-GCM` key byte length (`32`).
pub const RECOVERY_BUNDLE_AEAD_KEY_BYTES: usize = 32;
/// `CMT-4` key-commitment byte length (`32`).
pub const RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES: usize = 32;
/// `SP 800-38D` `AES-256-GCM` nonce byte length (`12`).
pub const RECOVERY_BUNDLE_NONCE_BYTES: usize = 12;
/// `AES-256-GCM` authentication tag byte length (`16`).
pub const RECOVERY_BUNDLE_TAG_BYTES: usize = 16;

/// Holder root seed byte length (`32`).
pub const HOLDER_SEED_BYTES: usize = 32;
/// Optional publisher derivation seed byte length (`32`).
pub const PUBLISHER_DERIVATION_SEED_BYTES: usize = 32;
/// Leading plaintext framing version byte (`0x01_u8`).
pub const RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1: u8 = 0x01_u8;
/// Holder-only plaintext frame byte length (`1 + 32 = 33`).
pub const RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES: usize = 33;
/// Holder + publisher plaintext frame byte length (`1 + 32 + 32 = 65`).
pub const RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES: usize = 65;
/// Holder-only ciphertext + GCM tag byte length (`33 + 16 = 49`).
pub const RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES: usize = 49;
/// Holder + publisher ciphertext + GCM tag byte length (`65 + 16 = 81`).
pub const RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES: usize = 81;

/// EFF Long Wordlist cardinality (`6^5 = 7_776`).
pub const EFF_LONG_WORDLIST_SIZE: usize = 7_776;
/// Default EFF passphrase word count (`6`, `~77.5` bits).
pub const EFF_DEFAULT_WORD_COUNT: usize = 6;
/// High-assurance EFF passphrase word count (`8`, `~103.4` bits).
pub const EFF_HIGH_ASSURANCE_WORD_COUNT: usize = 8;
/// NIST SP 800-63B-4 minimum Unicode scalar count for custom passphrases (`15`).
pub const MIN_CUSTOM_PASSPHRASE_UNICODE_CHARS: usize = 15;
/// Hard UTF-8 byte cap on passphrases with zero silent truncation (`1_024`).
pub const MAX_PASSPHRASE_UTF8_BYTES: usize = 1_024;
/// Recommended offline-entropy advisory floor in bits (`70`).
pub const RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS: u16 = 70;

/// Closed `.ctrecovery.json` schema version identifier (`XA-01`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-01, BRANCH-CLOSED-SET-ORDER, BRANCH-BUNDLE-IDENTIFIER-SPELLING-AND-ADMIT
/// // Contract: RecoveryBundleVersion::V1 maps to "v1" with wire code 1 and round-trips try_from_name while refusing unknown versions.
/// // Arrange: RecoveryBundleVersion::V1 and an unsupported spelling "v2".
/// // Act: inspect name(), wire_code(), and admit "v1" and "v2" via try_from_name.
/// // Assert: "v1" admits V1 at wire code 1 and "v2" refuses with UnsupportedBundleVersion.
/// use concrete_identity_stage::error::RecoveryBundleRefusal;
/// use concrete_identity_stage::recovery_bundle::RecoveryBundleVersion;
///
/// // Arrange
/// let v1 = RecoveryBundleVersion::V1;
///
/// // Act
/// let ok = RecoveryBundleVersion::try_from_name(v1.name());
/// let err = RecoveryBundleVersion::try_from_name("v2");
///
/// // Assert
/// assert_eq!(v1.name(), "v1");
/// assert_eq!(v1.wire_code(), 1_u8);
/// assert_eq!(ok, Ok(RecoveryBundleVersion::V1));
/// assert_eq!(
///     err,
///     Err(RecoveryBundleRefusal::UnsupportedBundleVersion {
///         version_text: String::from("v2"),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleVersion {
    /// Schema version `v1` (`"v1"`, wire code `1_u8`).
    V1,
}

/// Closed KDF profile identifier for `.ctrecovery.json` `v1` (`IW-05`, `NF-M13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleKdfProfile {
    /// RustCrypto `Argon2id` `v0x13` password KDF (`"argon2id_v0x13"`, wire code `1_u8`).
    Argon2idV0x13,
    /// `256`-bit recovery key with `KMAC256` derivation (`"recovery_key_kmac256"`, wire code `2_u8`).
    RecoveryKeyKmac256,
}

/// Closed AEAD + key-commitment cipher profile identifier (`IW-05`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleCipherProfile {
    /// `AES-256-GCM` + `KMAC256` `CMT-4` key commitment `v1` (`"aes_256_gcm_kmac256_cmt4_v1"`, wire code `1_u8`).
    Aes256GcmKmac256Cmt4V1,
}

/// Closed account binding status recorded in AAD at backup export time (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleBindingStatus {
    /// Account was unbound on-chain at backup export (`"unbound_at_export"`, wire code `1_u8`).
    UnboundAtExport,
    /// Account was bound on-chain at backup export (`"bound_at_export"`, wire code `2_u8`).
    BoundAtExport,
}

/// Closed top-level `.ctrecovery.json` `v1` JSON object key identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleTopLevelField {
    /// `"bundle_version"` (`1_u8`).
    BundleVersion,
    /// `"principal_id_form"` (`2_u8`).
    PrincipalIdForm,
    /// `"principal_id"` (`3_u8`).
    PrincipalId,
    /// `"signing_scheme"` (`4_u8`).
    SigningScheme,
    /// `"handshake_commitment_form"` (`5_u8`).
    HandshakeCommitmentForm,
    /// `"handshake_commitment"` (`6_u8`).
    HandshakeCommitment,
    /// `"pq_anchor_commitment_form"` (`7_u8`).
    PqAnchorCommitmentForm,
    /// `"pq_anchor_commitment"` (`8_u8`).
    PqAnchorCommitment,
    /// `"caip2_chain_id"` (`9_u8`).
    Caip2ChainId,
    /// `"binding_status_at_backup"` (`10_u8`).
    BindingStatusAtBackup,
    /// `"has_publisher_derivation_seed"` (`11_u8`).
    HasPublisherDerivationSeed,
    /// `"kdf_profile"` (`12_u8`).
    KdfProfile,
    /// `"kdf_params"` (`13_u8`).
    KdfParams,
    /// `"cipher_profile"` (`14_u8`).
    CipherProfile,
    /// `"nonce"` (`15_u8`).
    Nonce,
    /// `"key_commitment"` (`16_u8`).
    KeyCommitment,
    /// `"ciphertext"` (`17_u8`).
    Ciphertext,
    /// `"created_at_utc_secs"` (`18_u8`).
    CreatedAtUtcSecs,
    /// `"pq_provenance"` (`19_u8`).
    PqProvenance,
}

/// Closed nested `"kdf_params"` JSON object key identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleKdfParamsField {
    /// `"version"` (`1_u8`).
    Version,
    /// `"memory_kib"` (`2_u8`).
    MemoryKib,
    /// `"time_cost"` (`3_u8`).
    TimeCost,
    /// `"lanes"` (`4_u8`).
    Lanes,
    /// `"salt"` (`5_u8`).
    Salt,
    /// `"output_bytes"` (`6_u8`).
    OutputBytes,
}

/// Closed nested `"pq_provenance"` JSON object key identifier (`XA-01`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleProvenanceField {
    /// `"scheme"` (`1_u8`).
    Scheme,
    /// `"context"` (`2_u8`).
    Context,
    /// `"public_key"` (`3_u8`).
    PublicKey,
    /// `"signature"` (`4_u8`).
    Signature,
}

/// Closed unlock-secret generation mode (`IW-05`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryPassphraseGenerationKind {
    /// `6`-word EFF Long Wordlist passphrase (`"eff_six_word"`, wire code `1_u8`).
    EffSixWord,
    /// `8`-word EFF Long Wordlist passphrase (`"eff_eight_word"`, wire code `2_u8`).
    EffEightWord,
    /// `256`-bit random recovery key (`"recovery_key_256_bit"`, wire code `3_u8`).
    RecoveryKey256Bit,
}

/// Closed non-silent custom passphrase strength advisory (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PassphraseStrengthAdvisory {
    /// Estimated offline entropy `>= 70` bits (`"meets_recommended_70_bits"`, wire code `1_u8`).
    MeetsRecommended70Bits,
    /// Estimated offline entropy `< 70` bits (`"below_recommended_70_bits"`, wire code `2_u8`).
    BelowRecommended70Bits,
}

/// Closed pre-KDF `ML-DSA-87` provenance verification status (`IW-05`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleProvenanceStatus {
    /// Optional `pq_provenance` was absent on this `v1` bundle (`"absent"`, wire code `1_u8`).
    Absent,
    /// Optional `pq_provenance` passed key-commitment and `ML-DSA-87` signature verification (`"verified_ml_dsa_87"`, wire code `2_u8`).
    VerifiedMlDsa87,
}

/// Closed additive zero-ECC V2 extension seam descriptor (`v1` admits zero V2 payloads).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleV2SeamKind {
    /// `D-V2-SLIP39-THRESHOLD-SHARES` (`"slip39_threshold_shares"`, wire code `1_u8`).
    Slip39ThresholdShares,
    /// `D-V2-HSM-WRAPPING-PKCS11-V32` (`"hsm_wrapping_pkcs11_v32"`, wire code `2_u8`).
    HsmWrappingPkcs11V32,
    /// `D-V2-SPLIT-SECRET-2SKD` (`"split_secret_2skd"`, wire code `3_u8`).
    SplitSecret2Skd,
}

/// Validated KDF parameter block bound into canonical AAD (`IW-05`, `XA-01`, `NF-M13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleKdfParams {
    /// Validated `Argon2id` `v0x13` parameters paired with a non-zero `32`-byte salt.
    Argon2id {
        /// Validated `Argon2id` parameter triple from [`crate::settings`].
        params: Argon2idParameterSet,
        /// Non-zero `32`-byte KDF salt.
        salt: [u8; RECOVERY_BUNDLE_SALT_BYTES],
    },
    /// `256`-bit `recovery_key_kmac256` profile paired with a non-zero `32`-byte salt.
    RecoveryKeyKmac256 {
        /// Non-zero `32`-byte KDF salt.
        salt: [u8; RECOVERY_BUNDLE_SALT_BYTES],
    },
}

/// Constructor parameters for [`RecoveryBundlePqProvenance::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryBundlePqProvenanceConstructorParams {
    /// `2_592`-byte non-zero `ML-DSA-87` public key.
    pub mldsa87_public_key: Vec<u8>,
    /// `4_627`-byte non-zero `ML-DSA-87` signature.
    pub mldsa87_signature: Vec<u8>,
}

/// Validated optional pre-KDF `ML-DSA-87` provenance block (`IW-05`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryBundlePqProvenance {
    pub(super) mldsa87_public_key: Vec<u8>,
    pub(super) mldsa87_signature: Vec<u8>,
}

/// Constructor parameters for [`RecoveryBundleAadHeader::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryBundleAadHeaderConstructorParams {
    /// Bundle schema version (`V1`).
    pub bundle_version: RecoveryBundleVersion,
    /// Principal identifier form (`EvmBytes20` or `ProtocolBytes64`).
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Non-zero principal bytes (`20` B for `EvmBytes20`, `64` B for `ProtocolBytes64`).
    pub principal_id: Vec<u8>,
    /// Handshake-admitted signing scheme identifier.
    pub signing_scheme: SignatureSchemeId,
    /// Handshake key-commitment form descriptor.
    pub handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Non-zero `64`-byte handshake key commitment.
    pub handshake_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Post-quantum anchor key-commitment form descriptor.
    pub pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor,
    /// Non-zero `64`-byte `ML-DSA-87` post-quantum anchor key commitment.
    pub pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Printable ASCII CAIP-2 `<namespace>:<reference>` chain identifier (`3..=128` B).
    pub caip2_chain_id: String,
    /// Account binding status observed when the backup was exported.
    pub binding_status_at_backup: RecoveryBundleBindingStatus,
    /// Whether the encrypted plaintext carries a `32`-byte `publisher_derivation_seed`.
    pub has_publisher_derivation_seed: bool,
    /// Validated KDF parameters (`Argon2id` or `RecoveryKeyKmac256`) and non-zero salt.
    pub kdf_params: RecoveryBundleKdfParams,
    /// Closed AEAD + key-commitment cipher profile (`Aes256GcmKmac256Cmt4V1`).
    pub cipher_profile: RecoveryBundleCipherProfile,
    /// Non-zero `12`-byte `AES-256-GCM` nonce.
    pub nonce: [u8; RECOVERY_BUNDLE_NONCE_BYTES],
    /// Non-zero UTC creation timestamp in Unix seconds.
    pub created_at_utc_secs: u64,
}

/// Validated public AAD header sealed behind private fields (`IW-05`, `CR-07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryBundleAadHeader {
    pub(super) bundle_version: RecoveryBundleVersion,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) principal_id: Vec<u8>,
    pub(super) signing_scheme: SignatureSchemeId,
    pub(super) handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    pub(super) handshake_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor,
    pub(super) pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) caip2_chain_id: String,
    pub(super) binding_status_at_backup: RecoveryBundleBindingStatus,
    pub(super) has_publisher_derivation_seed: bool,
    pub(super) kdf_params: RecoveryBundleKdfParams,
    pub(super) cipher_profile: RecoveryBundleCipherProfile,
    pub(super) nonce: [u8; RECOVERY_BUNDLE_NONCE_BYTES],
    pub(super) created_at_utc_secs: u64,
}

/// Constructor parameters for [`AdmittedRecoveryBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdmittedRecoveryBundleConstructorParams {
    /// Validated public AAD header.
    pub header: RecoveryBundleAadHeader,
    /// Non-zero `32`-byte `CMT-4` key commitment.
    pub key_commitment: [u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES],
    /// Ciphertext + `16`-byte GCM tag (`49` B holder-only or `81` B with publisher seed).
    pub ciphertext: Vec<u8>,
    /// Optional validated pre-KDF `ML-DSA-87` provenance block.
    pub pq_provenance: Option<RecoveryBundlePqProvenance>,
}

/// Validated `.ctrecovery.json` `v1` recovery bundle sealed behind private fields (`IW-05`, `CR-07`, `XA-01`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdmittedRecoveryBundle {
    pub(super) header: RecoveryBundleAadHeader,
    pub(super) key_commitment: [u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES],
    pub(super) ciphertext: Vec<u8>,
    pub(super) pq_provenance: Option<RecoveryBundlePqProvenance>,
}

/// Secret-bearing holder and optional publisher seed carrier (`!Copy`, form-descriptor-only `Debug`/`Display`, `CR-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RecoveryBundleSecretMaterial {
    /// `32`-byte `CustodyProtected` `SecretFormDescriptor::HolderSeed`.
    pub holder_seed: SecretWrapper,
    /// Optional `32`-byte `CustodyProtected` `SecretFormDescriptor::PublisherDerivationSeed`.
    pub publisher_derivation_seed: Option<SecretWrapper>,
}

/// Secret-bearing unlock credential (`!Copy`, form-descriptor-only `Debug`/`Display`, `IW-05`, `CR-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum RecoveryUnlockSecret {
    /// UTF-8 passphrase confined in `MemoryOnly` `DerivedKeyMaterial` [`SecretWrapper`].
    Passphrase(SecretWrapper),
    /// `256`-bit random recovery key confined in `MemoryOnly` `DerivedKeyMaterial` [`SecretWrapper`].
    RecoveryKey256(SecretWrapper),
}
