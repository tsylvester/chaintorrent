//! Validated revocable `VerifierKeys`, explicit `VoucherNonce` deduplication identity, upstream target, calldata verifier public key, operational bounds, plan parameters, and member declaration types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    VoucherNonce,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierFinalityMode,
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierSlotRelation,
    ClaimVerifierTransientFailureKind, ClaimVerifierVoucherVersion, VerifierKeyFormDescriptor,
    VerifierKeyStatus, VoucherReplayKeyingPolicy,
};
use super::interface_error::ClaimVerifierDeclarationError;

/// Constructor parameters for [`VerifierKeyValidityWindow::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifierKeyValidityWindowConstructorParams {
    /// Inclusive validity-window start Unix timestamp in seconds (`>= MIN_UNIX_TIMESTAMP_SECONDS`).
    pub valid_from_unix_seconds: u64,
    /// Inclusive validity-window end Unix timestamp in seconds (`> valid_from_unix_seconds`).
    pub valid_until_unix_seconds: u64,
}

/// Two-arm return type for [`VerifierKeyValidityWindow::try_new`].
pub type VerifierKeyValidityWindowReturn =
    Result<VerifierKeyValidityWindow, ClaimVerifierDeclarationError>;

/// Validated non-empty closed Unix validity window `[valid_from_unix_seconds, valid_until_unix_seconds]` for a revocable verifier key (`PC-07`).
///
/// # Examples
///
/// ```
/// // Covers: PC-07, BRANCH-VALIDITY-WINDOW-VALID, BRANCH-VALIDITY-WINDOW-CONTAINS-TIMESTAMP, BRANCH-VALIDITY-WINDOW-CONTAINS-VOUCHER
/// // Contract: VerifierKeyValidityWindow admits valid non-zero strictly ordered ranges and evaluates timestamp and voucher-window containment.
/// // Arrange: valid window [1_700_000_000, 1_700_100_000].
/// // Act: construct VerifierKeyValidityWindow and query contains_timestamp and contains_voucher_window.
/// // Assert: boundary timestamps and enclosed voucher window return true while outside timestamps return false.
/// use claim_verifier_port::declaration::{
///     ClaimVerifierDeclarationError, VerifierKeyValidityWindow,
///     VerifierKeyValidityWindowConstructorParams,
/// };
///
/// // Arrange
/// let params = VerifierKeyValidityWindowConstructorParams {
///     valid_from_unix_seconds: 1_700_000_000,
///     valid_until_unix_seconds: 1_700_100_000,
/// };
///
/// // Act
/// let window = VerifierKeyValidityWindow::try_new(params)?;
/// let inside_ts = window.contains_timestamp(1_700_050_000);
/// let outside_ts = window.contains_timestamp(1_700_100_001);
/// let inside_voucher = window.contains_voucher_window(1_700_000_000, 1_700_003_600);
///
/// // Assert
/// assert_eq!(window.valid_from_unix_seconds(), 1_700_000_000);
/// assert_eq!(window.valid_until_unix_seconds(), 1_700_100_000);
/// assert!(inside_ts);
/// assert!(!outside_ts);
/// assert!(inside_voucher);
/// # Ok::<(), ClaimVerifierDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifierKeyValidityWindow {
    pub(super) valid_from_unix_seconds: u64,
    pub(super) valid_until_unix_seconds: u64,
}

/// Constructor parameters for [`VerifierKeyRecord::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifierKeyRecordConstructorParams {
    /// Non-zero `64`-byte on-chain verifier key identifier.
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed verifier key form descriptor governing admitted signature schemes.
    pub key_form: VerifierKeyFormDescriptor,
    /// Bound signature scheme identifier admitted by `key_form`.
    pub scheme_id: SignatureSchemeId,
    /// Non-zero `64`-byte `CT-KEY-COMMIT-V1` public-key commitment.
    pub key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Current lifecycle status (`Active`, `Rotated`, or `Revoked`).
    pub status: VerifierKeyStatus,
    /// Validated closed Unix validity window for this key.
    pub validity_window: VerifierKeyValidityWindow,
}

/// Two-arm return type for [`VerifierKeyRecord::try_new`].
pub type VerifierKeyRecordReturn = Result<VerifierKeyRecord, ClaimVerifierDeclarationError>;

/// Validated revocable on-chain `VerifierKeys` registry record (`PC-07`).
///
/// # Examples
///
/// ```
/// // Covers: PC-07, BRANCH-KEY-RECORD-VALID, BRANCH-KEY-RECORD-ADMITS-ISSUANCE, BRANCH-KEY-RECORD-ADMITS-VERIFICATION
/// // Contract: Active MlDsa87Primary VerifierKeyRecord admits issuance inside its window and verification within both key and voucher windows.
/// // Arrange: Active MlDsa87Primary record over [1_700_000_000, 1_700_100_000].
/// // Act: construct VerifierKeyRecord and evaluate admits_issuance_at and admits_verification_at.
/// // Assert: issuance at 1_700_001_000 and verification at 1_700_002_000 return true while expired verification returns false.
/// use claim_verifier_port::declaration::{
///     ClaimVerifierDeclarationError, VerifierKeyFormDescriptor, VerifierKeyRecord,
///     VerifierKeyRecordConstructorParams, VerifierKeyStatus, VerifierKeyValidityWindow,
///     VerifierKeyValidityWindowConstructorParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let window = VerifierKeyValidityWindow::try_new(VerifierKeyValidityWindowConstructorParams {
///     valid_from_unix_seconds: 1_700_000_000,
///     valid_until_unix_seconds: 1_700_100_000,
/// })?;
/// let record = VerifierKeyRecord::try_new(VerifierKeyRecordConstructorParams {
///     verifier_key_id: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     key_form: VerifierKeyFormDescriptor::MlDsa87Primary,
///     scheme_id: SignatureSchemeId::MlDsa87,
///     key_commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     status: VerifierKeyStatus::Active,
///     validity_window: window,
/// })?;
///
/// // Act
/// let can_issue = record.admits_issuance_at(1_700_001_000);
/// let can_verify = record.admits_verification_at(1_700_001_000, 1_700_004_600, 1_700_002_000, false);
/// let expired_verify = record.admits_verification_at(1_700_001_000, 1_700_004_600, 1_700_005_000, false);
///
/// // Assert
/// assert!(can_issue);
/// assert!(can_verify);
/// assert!(!expired_verify);
/// # Ok::<(), ClaimVerifierDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifierKeyRecord {
    pub(super) verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) key_form: VerifierKeyFormDescriptor,
    pub(super) scheme_id: SignatureSchemeId,
    pub(super) key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) status: VerifierKeyStatus,
    pub(super) validity_window: VerifierKeyValidityWindow,
}

/// Constructor parameters for [`VerifierKeySet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifierKeySetConstructorParams {
    /// Non-empty bounded collection (`1..=MAX_VERIFIER_KEYS_PER_QUERY`) of distinct-ID [`VerifierKeyRecord`] entries.
    pub records: Vec<VerifierKeyRecord>,
}

/// Two-arm return type for [`VerifierKeySet::try_new`].
pub type VerifierKeySetReturn = Result<VerifierKeySet, ClaimVerifierDeclarationError>;

/// Validated bounded deterministic map of revocable [`VerifierKeyRecord`] entries keyed by `verifier_key_id` (`PC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifierKeySet {
    pub(super) records: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], VerifierKeyRecord>,
}

/// Constructor parameters for [`VoucherDeduplicationIdentity::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoucherDeduplicationIdentityConstructorParams {
    /// Validated `CAIP-2` chain identifier (`eip155:<id>` or `chainpq:<id>`).
    pub chain_id: Caip2ChainId,
    /// Registry contract principal matching `chain_id.namespace()` width.
    pub registry_contract: PrincipalId,
    /// Non-zero `64`-byte post-quantum attestor `verifier_key_id`.
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Explicit non-zero `X33` [`VoucherNonce`].
    pub voucher_nonce: VoucherNonce,
}

/// Two-arm return type for [`VoucherDeduplicationIdentity::try_new`].
pub type VoucherDeduplicationIdentityReturn =
    Result<VoucherDeduplicationIdentity, ClaimVerifierDeclarationError>;

/// Validated signature-byte-independent explicit `VoucherNonce` replay and deduplication key (`PC-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, X33, BRANCH-DEDUP-IDENTITY-VALID
/// // Contract: VoucherDeduplicationIdentity keys replay strictly on (chain_id, registry_contract, verifier_key_id, voucher_nonce).
/// // Arrange: eip155:8453 chain ID, EvmBytes20 registry principal, non-zero verifier_key_id, and positive VoucherNonce.
/// // Act: construct VoucherDeduplicationIdentity via try_new and inspect accessors.
/// // Assert: every accessor matches the validated input fields with zero signature-byte dependence.
/// use claim_verifier_port::declaration::{
///     VoucherDeduplicationIdentity, VoucherDeduplicationIdentityConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, VoucherNonce,
///     VoucherNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let registry_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     nonce: 42,
/// })?;
/// let key_id = [0x44_u8; BYTES64_IDENTIFIER_BYTES];
///
/// // Act
/// let identity = VoucherDeduplicationIdentity::try_new(
///     VoucherDeduplicationIdentityConstructorParams {
///         chain_id: chain_id.clone(),
///         registry_contract: registry_contract.clone(),
///         verifier_key_id: key_id,
///         voucher_nonce,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(identity.chain_id(), &chain_id);
/// assert_eq!(identity.registry_contract(), &registry_contract);
/// assert_eq!(identity.verifier_key_id(), &key_id);
/// assert_eq!(identity.voucher_nonce(), voucher_nonce);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoucherDeduplicationIdentity {
    pub(super) chain_id: Caip2ChainId,
    pub(super) registry_contract: PrincipalId,
    pub(super) verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) voucher_nonce: VoucherNonce,
}

/// Constructor parameters for [`ClaimVerifierUpstreamTargetDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierUpstreamTargetConstructorParams {
    /// Non-empty printable-ASCII (`0x21..=0x7E`, `1..=256` bytes) upstream package or scope identifier.
    pub package_identifier: String,
    /// Non-zero `64`-byte upstream version-specifier metadata digest.
    pub version_specifier_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Requested multi-record escrow claim-set ceiling (`1..=MAX_COVERED_ESCROW_RECORDS`).
    pub requested_max_covered_records: u32,
}

/// Two-arm return type for [`ClaimVerifierUpstreamTargetDescriptor::try_new`].
pub type ClaimVerifierUpstreamTargetReturn =
    Result<ClaimVerifierUpstreamTargetDescriptor, ClaimVerifierDeclarationError>;

/// First-Finder-independent, commitment-free, salt-free upstream package target established at verification time (`PC-04`).
///
/// # Examples
///
/// ```
/// // Covers: PC-04, BRANCH-UPSTREAM-TARGET-VALID
/// // Contract: ClaimVerifierUpstreamTargetDescriptor admits printable-ASCII package identifiers with non-zero digest and bounded covered records.
/// // Arrange: "@chaintorrent/pkg-core", non-zero 64-byte digest, and requested_max_covered_records = 128.
/// // Act: construct ClaimVerifierUpstreamTargetDescriptor via try_new.
/// // Assert: accessors return exact identifier, digest, and record ceiling with zero salt or maintainer commitment.
/// use claim_verifier_port::declaration::{
///     ClaimVerifierDeclarationError, ClaimVerifierUpstreamTargetConstructorParams,
///     ClaimVerifierUpstreamTargetDescriptor,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
///
/// // Arrange
/// let digest = [0x55_u8; BYTES64_IDENTIFIER_BYTES];
/// let target = ClaimVerifierUpstreamTargetDescriptor::try_new(
///     ClaimVerifierUpstreamTargetConstructorParams {
///         package_identifier: String::from("@chaintorrent/pkg-core"),
///         version_specifier_digest: digest,
///         requested_max_covered_records: 128,
///     },
/// )?;
///
/// // Act
/// let pkg = target.package_identifier();
/// let max_records = target.requested_max_covered_records();
///
/// // Assert
/// assert_eq!(pkg, "@chaintorrent/pkg-core");
/// assert_eq!(target.version_specifier_digest(), &digest);
/// assert_eq!(max_records, 128);
/// # Ok::<(), ClaimVerifierDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierUpstreamTargetDescriptor {
    pub(super) package_identifier: String,
    pub(super) version_specifier_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) requested_max_covered_records: u32,
}

/// Constructor parameters for [`CalldataVerifierPublicKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CalldataVerifierPublicKeyConstructorParams {
    /// Non-zero `64`-byte registered verifier key identifier.
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed signature scheme identifier framing `public_key_bytes`.
    pub scheme_id: SignatureSchemeId,
    /// Non-zero canonical public-key calldata bytes matching `scheme_id` bounds.
    pub public_key_bytes: Vec<u8>,
}

/// Two-arm return type for [`CalldataVerifierPublicKey::try_new`].
pub type CalldataVerifierPublicKeyReturn =
    Result<CalldataVerifierPublicKey, ClaimVerifierDeclarationError>;

/// Validated calldata verifier public key storing its framed `CT-KEY-COMMIT-V1` commitment preimage (`PC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CalldataVerifierPublicKey {
    pub(super) verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) scheme_id: SignatureSchemeId,
    pub(super) public_key_bytes: Vec<u8>,
    pub(super) commitment_preimage: Vec<u8>,
}

/// Constructor parameters for [`ClaimVerifierOperationalBounds::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierOperationalBoundsConstructorParams {
    /// Outside-service call deadline ceiling in milliseconds (`100..=300_000`).
    pub max_call_deadline_millis: u64,
    /// Maximum bounded transient retry attempts (`0..=5`).
    pub max_retry_attempts: u8,
    /// Ordered set of transient failure flavors eligible for bounded retry.
    pub retryable_failures: BTreeSet<ClaimVerifierTransientFailureKind>,
    /// Maximum covered escrow records per voucher (`1..=4_096`).
    pub max_covered_escrow_records: u32,
    /// Maximum verifier key records per query (`1..=256`).
    pub max_verifier_keys_per_query: u16,
    /// Maximum single-use raw proof-material payload size in bytes (`1..=65_536`).
    pub max_proof_material_bytes: usize,
    /// Maximum upstream package identifier size in bytes (`1..=256`).
    pub max_upstream_target_bytes: usize,
}

/// Two-arm return type for [`ClaimVerifierOperationalBounds::try_new`].
pub type ClaimVerifierOperationalBoundsReturn =
    Result<ClaimVerifierOperationalBounds, ClaimVerifierDeclarationError>;

/// Validated bounded operational ceilings governing outside-service claim-verifier RPC calls.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierOperationalBounds {
    pub(super) max_call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retryable_failures: BTreeSet<ClaimVerifierTransientFailureKind>,
    pub(super) max_covered_escrow_records: u32,
    pub(super) max_verifier_keys_per_query: u16,
    pub(super) max_proof_material_bytes: usize,
    pub(super) max_upstream_target_bytes: usize,
}

/// Constructor parameters for [`ClaimVerifierPlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierPlanParamsConstructorParams {
    /// Selected closed claim-verifier family member identifier.
    pub member_id: ClaimVerifierIdentifier,
    /// Target claim-verifier operation kind for this plan stage.
    pub operation_kind: ClaimVerifierOperationKind,
    /// Target `CAIP-2` chain identifier (`eip155:<id>` or `chainpq:<id>`).
    pub caip2_chain_id: Caip2ChainId,
    /// Required closed claim-voucher wire schema version (`CtClaimVoucherV1`).
    pub required_voucher_version: ClaimVerifierVoucherVersion,
    /// Required `XA-11` `0-RTT`-rejecting TLS 1.3 profile form descriptor.
    pub required_tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Non-empty ordered set of admitted publisher claim-proof classes.
    pub admitted_proof_classes: BTreeSet<ClaimProofClassIdentifier>,
    /// Non-empty ordered set of admitted verifier key forms (always including `MlDsa87Primary`, plus `BaseDualClassical` on `Eip155`).
    pub admitted_verifier_key_forms: BTreeSet<VerifierKeyFormDescriptor>,
    /// Whether rotated (never revoked) verifier keys are admitted during verification.
    pub allow_rotated_keys_for_verification: bool,
    /// Maximum issued voucher TTL in seconds (`60..=86_400`).
    pub max_voucher_ttl_seconds: u64,
    /// Outside-service call deadline in milliseconds (`100..=300_000`).
    pub call_deadline_millis: u64,
    /// Maximum bounded transient retry attempts (`0..=5`).
    pub max_retry_attempts: u8,
}

/// Two-arm return type for [`ClaimVerifierPlanParams::try_new`].
pub type ClaimVerifierPlanParamsReturn =
    Result<ClaimVerifierPlanParams, ClaimVerifierDeclarationError>;

/// Validated pre-run stage plan parameters binding member selection, `CAIP-2` chain, `XA-11` TLS profile, and attestation policy (`PC-03`, `PC-07`, `XA-11`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierPlanParams {
    pub(super) member_id: ClaimVerifierIdentifier,
    pub(super) operation_kind: ClaimVerifierOperationKind,
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) required_voucher_version: ClaimVerifierVoucherVersion,
    pub(super) required_tls_profile_form: TlsProfileDescriptorFormDescriptor,
    pub(super) admitted_proof_classes: BTreeSet<ClaimProofClassIdentifier>,
    pub(super) admitted_verifier_key_forms: BTreeSet<VerifierKeyFormDescriptor>,
    pub(super) allow_rotated_keys_for_verification: bool,
    pub(super) max_voucher_ttl_seconds: u64,
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Constructor parameters for [`ClaimVerifierMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierMemberDeclarationConstructorParams {
    /// Closed family member identifier (`Attestor`).
    pub member_id: ClaimVerifierIdentifier,
    /// Non-empty ordered set of supported [`ClaimVerifierOperationKind`] operations.
    pub supported_operations: BTreeSet<ClaimVerifierOperationKind>,
    /// Non-empty ordered set of accepted [`ClaimVerifierVoucherVersion`] versions.
    pub accepted_voucher_versions: BTreeSet<ClaimVerifierVoucherVersion>,
    /// Non-empty ordered set of accepted [`ClaimVoucherFormDescriptor`] forms.
    pub accepted_voucher_forms: BTreeSet<ClaimVoucherFormDescriptor>,
    /// Non-empty ordered set of accepted [`ClaimProofClassIdentifier`] classes.
    pub accepted_proof_classes: BTreeSet<ClaimProofClassIdentifier>,
    /// Non-empty ordered set of accepted [`Caip2ChainNamespace`] namespaces.
    pub accepted_caip2_namespaces: BTreeSet<Caip2ChainNamespace>,
    /// Non-empty ordered set of accepted [`PrincipalIdFormDescriptor`] principal forms.
    pub accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Non-empty ordered set of accepted [`VerifierKeyFormDescriptor`] key forms.
    pub accepted_verifier_key_forms: BTreeSet<VerifierKeyFormDescriptor>,
    /// Non-empty ordered set of accepted `XA-11` [`TlsProfileDescriptorFormDescriptor`] TLS forms.
    pub accepted_tls_profile_forms: BTreeSet<TlsProfileDescriptorFormDescriptor>,
    /// Non-empty ordered set of accepted unscoped memory-only `VerificationSecret` single-use forms (`PC-06`).
    pub accepted_proof_material_forms: BTreeSet<SingleUseFormDescriptor>,
    /// Explicit signature-byte-independent replay keying policy (`X33`).
    pub replay_keying_policy: VoucherReplayKeyingPolicy,
    /// First-Finder-independent upstream metadata claim-set establishment policy (`PC-04`).
    pub claim_set_policy: ClaimSetEstablishmentPolicy,
    /// Non-empty ordered set of cross-slot invariants enforced by the member.
    pub slot_relations: BTreeSet<ClaimVerifierSlotRelation>,
    /// Non-empty ordered set of required inner signature schemes.
    pub required_signature_schemes: BTreeSet<SignatureSchemeId>,
    /// Whether this member reads service-varying verifier keys before the DAG fold.
    pub uses_service_varying_verifier_keys: bool,
    /// Must be `false`: `claim-verifier-port` members never perform irreversible side effects.
    pub performs_irreversible_side_effect: bool,
    /// Non-irreversible finality classification.
    pub finality_mode: ClaimVerifierFinalityMode,
    /// Crash-repetition classification (`IdempotentWithoutCustody`).
    pub crash_repetition_mode: ClaimVerifierCrashRepetitionMode,
    /// Whether the member may raise a post-admission refusal (e.g., revoked key or TLS mismatch).
    pub can_raise_post_admission_refusal: bool,
    /// Must be `false`: no refusal can follow an own irreversible effect.
    pub refusal_can_follow_own_effect: bool,
    /// Validated operational bounds ceilings.
    pub operational_bounds: ClaimVerifierOperationalBounds,
}

/// Two-arm return type for [`ClaimVerifierMemberDeclaration::try_new`].
pub type ClaimVerifierMemberDeclarationReturn =
    Result<ClaimVerifierMemberDeclaration, ClaimVerifierDeclarationError>;

/// Validated non-irreversible `claim-verifier-port` member declaration consumed by fold acceptance and composition roots (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierMemberDeclaration {
    pub(super) member_id: ClaimVerifierIdentifier,
    pub(super) supported_operations: BTreeSet<ClaimVerifierOperationKind>,
    pub(super) accepted_voucher_versions: BTreeSet<ClaimVerifierVoucherVersion>,
    pub(super) accepted_voucher_forms: BTreeSet<ClaimVoucherFormDescriptor>,
    pub(super) accepted_proof_classes: BTreeSet<ClaimProofClassIdentifier>,
    pub(super) accepted_caip2_namespaces: BTreeSet<Caip2ChainNamespace>,
    pub(super) accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    pub(super) accepted_verifier_key_forms: BTreeSet<VerifierKeyFormDescriptor>,
    pub(super) accepted_tls_profile_forms: BTreeSet<TlsProfileDescriptorFormDescriptor>,
    pub(super) accepted_proof_material_forms: BTreeSet<SingleUseFormDescriptor>,
    pub(super) replay_keying_policy: VoucherReplayKeyingPolicy,
    pub(super) claim_set_policy: ClaimSetEstablishmentPolicy,
    pub(super) slot_relations: BTreeSet<ClaimVerifierSlotRelation>,
    pub(super) required_signature_schemes: BTreeSet<SignatureSchemeId>,
    pub(super) uses_service_varying_verifier_keys: bool,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) finality_mode: ClaimVerifierFinalityMode,
    pub(super) crash_repetition_mode: ClaimVerifierCrashRepetitionMode,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
    pub(super) operational_bounds: ClaimVerifierOperationalBounds,
}
