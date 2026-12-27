//! Narrow dependency bundles, operation parameter/output records, return/future aliases, and `test-support` regression/strategy types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey,
};
use entropy_port::call::EntropyCallDeps;
use hashing_port::call::HashingCallDeps;
use kdf_port::call::KdfCallDeps;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SigningKeyProduct;

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};
use crate::settings::Argon2idParameterSet;

#[cfg(any(test, feature = "test-support"))]
use super::interface::RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES;
use super::interface::{
    AdmittedRecoveryBundle, PassphraseStrengthAdvisory, RecoveryBundleBindingStatus,
    RecoveryBundleProvenanceStatus, RecoveryBundleSecretMaterial, RecoveryPassphraseGenerationKind,
    RecoveryUnlockSecret,
};

/// Deterministic NIST SP 800-63B-4 custom passphrase evaluation result (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoveryPassphraseEvaluation {
    /// Conservative deterministic offline-entropy estimate in bits.
    pub estimated_entropy_bits: u16,
    /// Visible non-silent advisory relative to [`super::interface::RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS`].
    pub advisory: PassphraseStrengthAdvisory,
}

/// Closed KDF selection supplied to [`super::seal_recovery_bundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryBundleSealKdfSelection {
    /// Seal with RustCrypto `Argon2id` `v0x13` using validated `params`.
    Argon2id(Argon2idParameterSet),
    /// Seal with `256`-bit `recovery_key_kmac256`.
    RecoveryKeyKmac256,
}

/// Optional `ML-DSA-87` provenance signing material supplied to [`super::seal_recovery_bundle`].
#[derive(Clone)]
pub struct SealProvenanceSigningParams {
    /// `2_592`-byte `ML-DSA-87` public key matching `pq_anchor_commitment`.
    pub mldsa87_public_key: Vec<u8>,
    /// Persistent `ML-DSA-87` signing key product passed to `signature-port`.
    pub signing_key: SigningKeyProduct,
}

/// Narrow injected port collaborator bundle for [`super::seal_recovery_bundle`].
#[derive(Clone, Copy)]
pub struct RecoveryBundleSealDeps<'a> {
    /// Injected `entropy-port` call collaborator for fresh `32`-byte salt and `12`-byte nonce draws.
    pub entropy_deps: &'a EntropyCallDeps,
    /// Injected `hashing-port` call collaborator for optional provenance transcript digesting.
    pub hashing_deps: &'a HashingCallDeps,
    /// Injected `kdf-port` call collaborator for `KMAC256` master/AEAD/`CMT-4` derivation.
    pub kdf_deps: &'a KdfCallDeps,
    /// Injected `signature-port` call collaborator for optional `ML-DSA-87` provenance signing.
    pub signature_deps: &'a SignatureCallDeps,
}

/// Narrow injected port collaborator bundle for [`super::unseal_recovery_bundle`].
#[derive(Clone, Copy)]
pub struct RecoveryBundleUnsealDeps<'a> {
    /// Injected `kdf-port` call collaborator for `KMAC256` master/AEAD/`CMT-4` derivation.
    pub kdf_deps: &'a KdfCallDeps,
}

/// Narrow injected port collaborator bundle for [`super::verify_bundle_provenance_pre_kdf`].
#[derive(Clone, Copy)]
pub struct RecoveryBundleProvenanceDeps<'a> {
    /// Injected `hashing-port` call collaborator for `CT-KEY-COMMIT-V1` and provenance transcript digests.
    pub hashing_deps: &'a HashingCallDeps,
    /// Injected `signature-port` call collaborator for `ML-DSA-87` provenance verification.
    pub signature_deps: &'a SignatureCallDeps,
}

/// Parameters for [`super::generate_recovery_secret`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GenerateRecoverySecretParams {
    /// Closed unlock-secret generation kind (`EffSixWord`, `EffEightWord`, or `RecoveryKey256Bit`).
    pub kind: RecoveryPassphraseGenerationKind,
    /// Stage idempotency key correlated with inner `entropy-port` draws.
    pub stage_key: StageIdempotencyKey,
}

/// Parameters for [`super::verify_bundle_provenance_pre_kdf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyBundleProvenanceParams<'a> {
    /// Admitted `.ctrecovery.json` `v1` bundle to verify ahead of KDF execution.
    pub bundle: &'a AdmittedRecoveryBundle,
    /// Narrowed execution stage idempotency key forwarded to `hashing-port` and `signature-port`.
    pub execution_key: ExecutionStageIdempotencyKey,
}

/// Parameters for [`super::seal_recovery_bundle`].
pub struct SealRecoveryBundleParams<'a> {
    /// Principal identifier form (`EvmBytes20` or `ProtocolBytes64`).
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Non-zero principal bytes matching `principal_id_form`.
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
    /// Account binding status at backup export time.
    pub binding_status_at_backup: RecoveryBundleBindingStatus,
    /// Selected KDF profile and parameters.
    pub kdf_selection: RecoveryBundleSealKdfSelection,
    /// Non-zero UTC creation timestamp in Unix seconds.
    pub created_at_utc_secs: u64,
    /// Secret passphrase or `256`-bit recovery key used to derive wrapping keys.
    pub unlock_secret: &'a RecoveryUnlockSecret,
    /// Narrowed execution stage idempotency key for inner port calls.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Optional `ML-DSA-87` provenance signing material.
    pub provenance_signing: Option<SealProvenanceSigningParams>,
}

/// Output produced by [`super::seal_recovery_bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRecoveryBundleOutput {
    /// Validated sealed `.ctrecovery.json` `v1` bundle.
    pub bundle: AdmittedRecoveryBundle,
    /// Canonical UTF-8 JSON bytes (`<= MAX_RECOVERY_BUNDLE_JSON_BYTES`).
    pub canonical_json_bytes: Vec<u8>,
}

/// Parameters for [`super::unseal_recovery_bundle`].
pub struct UnsealRecoveryBundleParams<'a> {
    /// Admitted `.ctrecovery.json` `v1` bundle to decrypt.
    pub bundle: &'a AdmittedRecoveryBundle,
    /// Secret passphrase or `256`-bit recovery key used to derive wrapping keys.
    pub unlock_secret: &'a RecoveryUnlockSecret,
    /// Stage idempotency key for inner `kdf-port` calls.
    pub stage_key: StageIdempotencyKey,
}

/// Direct two-arm return alias for [`super::parse_and_admit_recovery_bundle_json`].
pub type AdmittedRecoveryBundleReturn = Result<AdmittedRecoveryBundle, RecoveryBundleRefusal>;
/// Direct two-arm return alias for [`super::encode_canonical_bundle_aad`] and [`AdmittedRecoveryBundle::to_canonical_json_bytes`].
pub type RecoveryBundleBytesReturn = Result<Vec<u8>, RecoveryBundleRefusal>;
/// Direct two-arm return alias for [`super::evaluate_custom_passphrase_policy`].
pub type RecoveryPassphraseEvaluationReturn =
    Result<RecoveryPassphraseEvaluation, RecoveryBundleRefusal>;
/// Direct two-arm return alias for [`super::decrypt_recovery_bundle_framing`].
pub type RecoveryBundleDecryptFramingReturn =
    Result<RecoveryBundleSecretMaterial, RecoveryBundleRefusal>;
/// Direct two-arm return alias for [`super::generate_recovery_secret`].
pub type GenerateRecoverySecretReturn = Result<RecoveryUnlockSecret, IdentityLifecycleError>;
/// Sendable future alias returned by [`super::generate_recovery_secret`].
pub type GenerateRecoverySecretFuture<'a> =
    Pin<Box<dyn Future<Output = GenerateRecoverySecretReturn> + Send + 'a>>;
/// Direct two-arm return alias for [`super::verify_bundle_provenance_pre_kdf`].
pub type RecoveryBundleVerifyProvenanceReturn =
    Result<RecoveryBundleProvenanceStatus, IdentityLifecycleError>;
/// Sendable future alias returned by [`super::verify_bundle_provenance_pre_kdf`].
pub type RecoveryBundleVerifyProvenanceFuture<'a> =
    Pin<Box<dyn Future<Output = RecoveryBundleVerifyProvenanceReturn> + Send + 'a>>;
/// Direct two-arm return alias for [`super::seal_recovery_bundle`].
pub type RecoveryBundleSealReturn = Result<SealedRecoveryBundleOutput, IdentityLifecycleError>;
/// Sendable future alias returned by [`super::seal_recovery_bundle`].
pub type RecoveryBundleSealFuture<'a> =
    Pin<Box<dyn Future<Output = RecoveryBundleSealReturn> + Send + 'a>>;
/// Direct two-arm return alias for [`super::unseal_recovery_bundle`].
pub type RecoveryBundleUnsealReturn = Result<RecoveryBundleSecretMaterial, IdentityLifecycleError>;

/// Persisted parse-and-admit regression fixture replayed by unit tests and fuzz startup (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryBundleParseRegressionCase {
    /// Descriptive regression identifier.
    pub case_name: String,
    /// Raw untrusted `.ctrecovery.json` bytes.
    pub raw_json_bytes: Vec<u8>,
    /// Exact expected [`RecoveryBundleRefusal`].
    pub expected_refusal: RecoveryBundleRefusal,
}

/// Persisted decrypt-framing regression fixture replayed by unit tests and fuzz startup (`XA-01`, `CR-07`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryBundleDecryptFramingRegressionCase {
    /// Descriptive regression identifier.
    pub case_name: String,
    /// Admitted bundle carrying tampered ciphertext, commitment, or AAD.
    pub bundle: AdmittedRecoveryBundle,
    /// `32`-byte (or intentionally wrong-width) AEAD key bytes.
    pub aead_key_bytes: Vec<u8>,
    /// Expected `32`-byte `CMT-4` key commitment passed to `decrypt_recovery_bundle_framing`.
    pub expected_key_commitment: [u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES],
    /// Exact expected [`RecoveryBundleRefusal`].
    pub expected_refusal: RecoveryBundleRefusal,
}

/// Named `proptest` strategy alias for valid `.ctrecovery.json` `v1` byte documents.
#[cfg(any(test, feature = "test-support"))]
pub type ValidRecoveryBundleJsonStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy alias for malformed `.ctrecovery.json` byte documents.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedRecoveryBundleJsonStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy alias for malformed decrypt-framing regression inputs.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedRecoveryBundleDecryptFramingStrategy =
    BoxedStrategy<RecoveryBundleDecryptFramingRegressionCase>;
