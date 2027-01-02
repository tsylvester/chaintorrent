//! Public substitute constants, closed identifiers, stateful substitute configuration and transition types, error surfaces, and [`ClaimVerifierPortSubstitute`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, SingleUseWrapperError};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimProofClassIdentifier, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::acceptance::ClaimVerifierKeyRole;
use crate::declaration::{
    CalldataVerifierPublicKey, ClaimVerifierDeclarationError, ClaimVerifierMemberDeclaration,
    ClaimVerifierUpstreamTargetDescriptor, VerifierKeyFormDescriptor, VerifierKeyRecord,
    VerifierKeyStatus, VoucherDeduplicationIdentity,
};

pub use super::interface_contract::{
    ClaimVerifierPortContractDeps, ClaimVerifierPortContractError, ClaimVerifierPortContractFn,
    ClaimVerifierPortContractFuture, ClaimVerifierPortContractParams,
    ClaimVerifierPortContractPayload, ClaimVerifierPortContractReturn,
    ClaimVerifierPortContractSection, ClaimVerifierPortContractSuccessReturn,
    ClaimVerifierPortKeyLifecycleCase, ClaimVerifierPortKeyQueryCase,
    ClaimVerifierPortLifecycleOutcome, ClaimVerifierPortOuterEdgeRefusalCase,
    ClaimVerifierPortRoundTripCase,
};

/// Fixed non-zero `KMAC256` key used strictly for in-memory substitute proof-material digest matching so the upstream catalog stores `KeyedDigest` fingerprints and zero raw proof bytes (`PC-06`).
pub const SUBSTITUTE_PROOF_DIGEST_KEY: [u8; 32] = *b"CT-CLAIM-VERIFIER-SUB-PROOF-KEY1";

/// Domain-separation customization string isolating substitute proof verification digests within `SecretWrapper`'s `256`-byte customization ceiling (`PC-06`).
pub const SUBSTITUTE_PROOF_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.claim-verifier-substitute.proof.v1";

/// Domain-separation signing context isolating deterministic `Base` classical dual substitute signatures from `CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT` (`PC-03`).
pub const SUBSTITUTE_CLASSICAL_SIGNING_CONTEXT: &[u8] =
    b"chaintorrent.claim-voucher.dual-classical.v1";

/// Exact `SecretFormDescriptor::IdentitySigningKey` width in bytes required on every [`SubstituteRegisteredKey::signing_secret`] (`32`).
pub const SUBSTITUTE_SIGNING_SECRET_BYTES: usize = 32;

/// Closed identifier naming every outer-edge refusal no valid request payload reaches (`XA-11`).
///
/// # Examples
///
/// ```
/// // Covers: XA-11@v2, BRANCH-CLOSED-SET-ORDER-AND-SPELLING, BRANCH-SERVICE-MODE-REFUSAL-PROJECTION
/// // Contract: ClaimVerifierOuterEdgeRefusalKind::ALL is strictly ascending and projects bijectively through ClaimVerifierSubstituteServiceMode.
/// // Arrange: ClaimVerifierOuterEdgeRefusalKind::ALL.
/// // Act: project each kind through from_outer_edge_refusal and outer_edge_refusal and collect name() spellings.
/// // Assert: ALL is strictly ascending, every kind round-trips identically, spellings match all four declared strings, and Healthy projects to None.
/// use claim_verifier_port::port_substitute::{
///     ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierSubstituteServiceMode,
/// };
///
/// // Arrange
/// let all = ClaimVerifierOuterEdgeRefusalKind::ALL;
///
/// // Act
/// let names = all.map(ClaimVerifierOuterEdgeRefusalKind::name);
/// let round_tripped: Vec<_> = all
///     .into_iter()
///     .map(|k| ClaimVerifierSubstituteServiceMode::from_outer_edge_refusal(k).outer_edge_refusal())
///     .collect();
///
/// // Assert
/// assert!(all.windows(2).all(|w| w[0] < w[1]));
/// assert_eq!(
///     names,
///     [
///         "transport_timeout",
///         "endpoint_unavailable",
///         "rate_limited",
///         "tls_handshake_refused",
///     ]
/// );
/// assert_eq!(round_tripped, all.into_iter().map(Some).collect::<Vec<_>>());
/// assert_eq!(ClaimVerifierSubstituteServiceMode::Healthy.outer_edge_refusal(), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierOuterEdgeRefusalKind {
    /// Outside-service verifier RPC call exceeded its transport timeout (`"transport_timeout"`).
    TransportTimeout,
    /// Outside-service verifier endpoint was unavailable (`"endpoint_unavailable"`).
    EndpointUnavailable,
    /// Outside-service verifier rate-limited the caller (`"rate_limited"`).
    RateLimited,
    /// Outside-service verifier refused the `XA-11` TLS 1.3 handshake (`"tls_handshake_refused"`).
    TlsHandshakeRefused,
}

/// Closed operational service mode governing [`ClaimVerifierPortSubstitute`] outer-edge refusal behavior (`XA-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierSubstituteServiceMode {
    /// Service accepts admitted requests normally (`"healthy"`).
    Healthy,
    /// Service fails before decode with [`ClaimVerifierOuterEdgeRefusalKind::TransportTimeout`] (`"transport_timeout"`).
    TransportTimeout,
    /// Service fails before decode with [`ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable`] (`"endpoint_unavailable"`).
    EndpointUnavailable,
    /// Service fails before decode with [`ClaimVerifierOuterEdgeRefusalKind::RateLimited`] (`"rate_limited"`).
    RateLimited,
    /// Service fails before decode with [`ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused`] (`"tls_handshake_refused"`).
    TlsHandshakeRefused,
}

/// Registered revocable verifier key entry held by [`ClaimVerifierPortSubstitute`], pairing public registry metadata and calldata key with its deterministic substitute `IdentitySigningKey` secret (`PC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstituteRegisteredKey {
    /// Target `CAIP-2` chain identifier scoping this verifier key registration.
    pub chain_id: Caip2ChainId,
    /// Registry contract principal scoping this verifier key registration.
    pub registry_contract: PrincipalId,
    /// Validated revocable `VerifierKeys` record (`Active`, `Rotated`, or `Revoked`).
    pub record: VerifierKeyRecord,
    /// Canonical calldata verifier public key whose ID and scheme match `record`.
    pub calldata_public_key: CalldataVerifierPublicKey,
    /// Zeroize-on-drop `IdentitySigningKey` secret of width [`SUBSTITUTE_SIGNING_SECRET_BYTES`], formatted solely by form descriptor in `Debug`.
    pub signing_secret: SecretWrapper,
}

/// Deterministic ordered catalog key indexing upstream claim sets without First Finder or maintainer commitment dependence (`PC-04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubstituteUpstreamCatalogKey {
    /// Upstream package or scope identifier matching [`ClaimVerifierUpstreamTargetDescriptor::package_identifier`].
    pub package_identifier: String,
    /// Non-zero `64`-byte upstream version-specifier metadata digest.
    pub version_specifier_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// First-Finder-independent, commitment-free, salt-free upstream claim-set entry storing `KeyedDigest` proof fingerprints and zero raw proof bytes (`PC-04`, `PC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstituteUpstreamClaimSet {
    /// Narrowed `CT-MERKLE-512-4K-V1` claim-set commitment root issued on vouchers for this upstream target.
    pub claim_set_root: CtMerkle512Root,
    /// Bounded covered escrow record count within `MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS`.
    pub covered_record_count: u32,
    /// Non-empty set of publisher proof classes admitted for this upstream target.
    pub admitted_proof_classes: BTreeSet<ClaimProofClassIdentifier>,
    /// Optional expected `KMAC256` proof-material digest computed via [`ClaimVerifierPortSubstitute::compute_proof_digest`].
    pub expected_proof_digest: Option<KeyedDigest>,
}

/// Validated constructor parameters for [`ClaimVerifierPortSubstitute::try_new`] (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimVerifierPortSubstituteConstructorParams {
    /// Validated `claim-verifier-port` member declaration enforced on every invocation.
    pub declaration: ClaimVerifierMemberDeclaration,
    /// Exact closed set of signature schemes bound into the stage's signature collaborators.
    pub bound_signature_schemes: BTreeSet<SignatureSchemeId>,
    /// Explicit initial service mode (healthy or one of the four outer-edge refusal modes).
    pub service_mode: ClaimVerifierSubstituteServiceMode,
    /// Non-zero initial monotonic `VoucherNonce` counter seeded per `(chain_id, registry_contract, verifier_key_id)`.
    pub initial_next_voucher_nonce: u64,
    /// Initial revocable verifier keys registered in the substitute's stateful registry.
    pub registered_keys: Vec<SubstituteRegisteredKey>,
    /// Deterministic upstream claim-set catalog keyed by `(package_identifier, version_specifier_digest)`.
    pub upstream_catalog: BTreeMap<SubstituteUpstreamCatalogKey, SubstituteUpstreamClaimSet>,
    /// Pre-seeded spent explicit `VoucherDeduplicationIdentity` entries refused as replays (`X33`).
    pub pre_spent_vouchers: BTreeSet<VoucherDeduplicationIdentity>,
}

/// Parameters for [`ClaimVerifierPortSubstitute::register_verifier_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstituteRegisterKeyParams {
    /// Validated non-duplicate verifier key registration entry.
    pub key: SubstituteRegisteredKey,
}

/// Parameters for [`ClaimVerifierPortSubstitute::rotate_verifier_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstituteRotateKeyParams {
    /// Target `CAIP-2` chain identifier scoping the predecessor and replacement keys.
    pub chain_id: Caip2ChainId,
    /// Target registry contract principal scoping the predecessor and replacement keys.
    pub registry_contract: PrincipalId,
    /// `64`-byte identifier of the currently `Active` predecessor verifier key.
    pub predecessor_verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Newly registered `Active` replacement verifier key matching scope and `key_form`.
    pub replacement_key: SubstituteRegisteredKey,
}

/// Parameters for [`ClaimVerifierPortSubstitute::revoke_verifier_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstituteRevokeKeyParams {
    /// Target `CAIP-2` chain identifier scoping the verifier key to revoke.
    pub chain_id: Caip2ChainId,
    /// Target registry contract principal scoping the verifier key to revoke.
    pub registry_contract: PrincipalId,
    /// `64`-byte identifier of the registered verifier key to revoke unconditionally (`PC-07`).
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Borrowed parameters for [`ClaimVerifierPortSubstitute::compute_proof_digest`] computing a secret-free `KMAC256` fingerprint without copying raw proof bytes (`PC-06`).
#[derive(Debug)]
pub struct SubstituteProofDigestParams<'a> {
    /// Borrowed single-use raw proof material wrapper.
    pub raw_proof_material: &'a SingleUseWrapper,
    /// Borrowed upstream target descriptor framing the proof digest context.
    pub upstream_target: &'a ClaimVerifierUpstreamTargetDescriptor,
    /// Publisher proof class framing the proof digest context.
    pub proof_class: ClaimProofClassIdentifier,
}

/// Direct two-arm return alias for [`ClaimVerifierPortSubstitute::try_new`].
pub type ClaimVerifierPortSubstituteReturn =
    Result<ClaimVerifierPortSubstitute, ClaimVerifierSubstituteConfigError>;

/// Direct two-arm return alias for stateful key-registry transitions on [`ClaimVerifierPortSubstitute`].
pub type ClaimVerifierSubstituteStateReturn = Result<(), ClaimVerifierSubstituteConfigError>;

/// Direct two-arm return alias for [`ClaimVerifierPortSubstitute::compute_proof_digest`].
pub type SubstituteProofDigestReturn = Result<KeyedDigest, ClaimVerifierSubstituteConfigError>;

/// Uniquely owned secret-free configuration and state-transition error returned by [`ClaimVerifierPortSubstitute`] (`PC-04`, `PC-06`, `PC-07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimVerifierSubstituteConfigError {
    /// Bound signature schemes disagreed with `declaration.required_signature_schemes()`.
    SignatureSchemeMismatch {
        /// Required schemes absent from `bound_signature_schemes`.
        missing_schemes: BTreeSet<SignatureSchemeId>,
        /// Extra bound schemes absent from `declaration.required_signature_schemes()`.
        unexpected_schemes: BTreeSet<SignatureSchemeId>,
    },
    /// Initial monotonic `VoucherNonce` counter was zero (`X33`).
    ZeroInitialVoucherNonce,
    /// Registered key `chain_id.namespace()` disagreed with `registry_contract.form_descriptor()`.
    NamespacePrincipalMismatch {
        /// `CAIP-2` chain namespace of the registration.
        namespace: Caip2ChainNamespace,
        /// Mismatched principal form descriptor of `registry_contract`.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Duplicate `(chain_id, registry_contract, verifier_key_id)` registration attempted.
    DuplicateRegisteredKey {
        /// Conflicting `64`-byte `verifier_key_id`.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Registered `calldata_public_key.verifier_key_id()` disagreed with `record.verifier_key_id()`.
    CalldataKeyIdMismatch,
    /// Registered `calldata_public_key.scheme_id()` disagreed with `record.scheme_id()`.
    CalldataKeySchemeMismatch {
        /// Scheme declared on `VerifierKeyRecord`.
        record_scheme: SignatureSchemeId,
        /// Scheme declared on `CalldataVerifierPublicKey`.
        calldata_scheme: SignatureSchemeId,
    },
    /// Registered `signing_secret` did not carry `SecretFormDescriptor::IdentitySigningKey { declared_byte_length: SUBSTITUTE_SIGNING_SECRET_BYTES }`.
    InvalidSigningSecretForm {
        /// Rejected secret form descriptor.
        form_descriptor: SecretFormDescriptor,
    },
    /// Rotation or revocation target `(chain_id, registry_contract, verifier_key_id)` was not registered.
    UnregisteredKeyTarget {
        /// Missing `64`-byte `verifier_key_id`.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Predecessor verifier key targeted for rotation was not `VerifierKeyStatus::Active`.
    PredecessorKeyNotActive {
        /// Observed non-active predecessor status (`Rotated` or `Revoked`).
        status: VerifierKeyStatus,
    },
    /// Replacement key scope `(chain_id, registry_contract)` disagreed with rotation target scope.
    ReplacementKeyScopeMismatch,
    /// Replacement key supplied for rotation was not `VerifierKeyStatus::Active`.
    ReplacementKeyNotActive {
        /// Observed non-active replacement status (`Rotated` or `Revoked`).
        status: VerifierKeyStatus,
    },
    /// Replacement key `key_form` disagreed with the predecessor key's `key_form`.
    ReplacementKeyFormMismatch {
        /// Predecessor verifier key form descriptor.
        expected_form: VerifierKeyFormDescriptor,
        /// Mismatched replacement verifier key form descriptor.
        actual_form: VerifierKeyFormDescriptor,
    },
    /// Upstream catalog entry `covered_record_count` fell outside `MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS`.
    CoveredRecordCountOutOfBounds {
        /// Out-of-bounds record count.
        actual_count: u32,
        /// Inclusive minimum allowed record count.
        min_count: u32,
        /// Inclusive maximum allowed record count.
        max_count: u32,
    },
    /// Upstream catalog entry declared zero admitted proof classes.
    EmptyAdmittedProofClasses,
    /// Wrapped [`ClaimVerifierDeclarationError`] returned while rebuilding a [`VerifierKeyRecord`].
    DeclarationEnvelope(ClaimVerifierDeclarationError),
    /// Wrapped [`SingleUseWrapperError`] returned while computing a proof digest.
    SingleUseWrapper(SingleUseWrapperError),
}

/// Uniquely owned secret-free opaque member error carried unchanged as the `source` inside [`crate::error::ClaimVerifierError`] (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimVerifierSubstituteError {
    /// Simulated outer-edge transport timeout (`PreEffectFailure`).
    TransportTimeout,
    /// Simulated outer-edge endpoint unavailability (`PreEffectFailure`).
    EndpointUnavailable,
    /// Simulated outer-edge rate limiting (`PreEffectFailure`).
    RateLimited,
    /// Simulated outer-edge `XA-11` TLS 1.3 handshake refusal (`PreEffectFailure`).
    TlsHandshakeRefused,
    /// `XA-11` `TlsProfileDescriptor::decode_receipt` refused a malformed or non-conforming TLS profile.
    TlsProfileDecode(KeyCommitmentError),
    /// Upstream target `(package_identifier, version_specifier_digest)` was absent from the catalog (`PC-04`).
    UpstreamTargetIneligible,
    /// Catalog claim-set record count exceeded the caller's requested or form-declared limit.
    CoveredRecordLimitExceeded {
        /// Record count available in the upstream claim set.
        available_records: u32,
        /// Effective maximum covered records admitted by the request.
        max_records: u32,
    },
    /// Raw proof material failed proof-class admission, non-zero validation, or constant-time digest matching (`PC-06`).
    ProofVerificationRejected,
    /// No active signing key in the required role admitted issuance at the call timestamp (`PC-07`).
    NoActiveSigningKey {
        /// Key role lacking an active signing key (`PrimaryMlDsa87` or `DualClassical`).
        key_role: ClaimVerifierKeyRole,
    },
    /// Advancing the monotonic per-key `VoucherNonce` counter would overflow `u64::MAX` (`X33`).
    VoucherNonceExhausted,
    /// Zero registered verifier keys matched the query's scope, key form, and optional ID filter (`PC-07@v2`).
    NoMatchingVerifierKeys,
    /// More registered verifier keys matched the query than `input_form.max_keys_returned` admits (`PC-07@v2`).
    MatchedVerifierKeysLimitExceeded {
        /// Total count of registered verifier keys matching the query's scope, key form, and optional ID filter.
        available_keys: usize,
        /// Maximum key count admitted by `input_form.max_keys_returned`.
        max_keys: usize,
    },
    /// Decoded voucher `chain_id` disagreed with `plan_params.caip2_chain_id()` (`PC-03`).
    VoucherChainIdMismatch {
        /// Stage plan `CAIP-2` chain identifier.
        expected_chain_id: Caip2ChainId,
        /// Voucher `CAIP-2` chain identifier.
        actual_chain_id: Caip2ChainId,
    },
    /// Decoded voucher `proof_class` was outside plan admitted or declaration accepted proof classes.
    UnadmittedVoucherProofClass {
        /// Rejected publisher proof class.
        proof_class: ClaimProofClassIdentifier,
    },
    /// Required verifier key was absent from `input.registered_keys()` or the substitute's stateful registry (`PC-07`).
    UnregisteredVerifierKey {
        /// Role of the missing verifier key.
        key_role: ClaimVerifierKeyRole,
        /// `64`-byte identifier of the missing verifier key.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Registered key form, scheme, commitment, or calldata public key preimage disagreed with the voucher or registry (`PC-07`).
    CalldataKeyCommitmentMismatch {
        /// Role of the mismatched verifier key.
        key_role: ClaimVerifierKeyRole,
        /// `64`-byte identifier of the mismatched verifier key.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Deterministic substitute signature failed length or constant-time `subtle::ConstantTimeEq` verification (`PC-03`).
    SignatureVerificationFailed {
        /// Role whose signature failed verification (`PrimaryMlDsa87` or `DualClassical`).
        key_role: ClaimVerifierKeyRole,
    },
    /// Participating verifier key was unconditionally refused because its authoritative status is `Revoked` (`PC-07`).
    RevokedVerifierKey {
        /// Role of the revoked verifier key.
        key_role: ClaimVerifierKeyRole,
        /// `64`-byte identifier of the revoked verifier key.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Participating verifier key has status `Rotated` while `allow_rotated_keys_for_verification` is `false` (`PC-07`).
    RotatedKeyDisallowed {
        /// Role of the rotated verifier key.
        key_role: ClaimVerifierKeyRole,
        /// `64`-byte identifier of the rotated verifier key.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Voucher validity window `[issued_at, expires_at]` lay outside a participating key's validity window (`PC-07`).
    VoucherWindowOutsideKeyValidity {
        /// Role of the verifier key whose validity window excluded the voucher.
        key_role: ClaimVerifierKeyRole,
        /// `64`-byte identifier of the verifier key.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Verification call timestamp lay outside the voucher's `[issued_at, expires_at]` window (`PC-03`).
    VerificationTimestampOutsideVoucherWindow {
        /// Caller-injected verification Unix timestamp in seconds.
        call_timestamp_unix_seconds: u64,
        /// Voucher issuance Unix timestamp in seconds.
        issued_at_unix_seconds: u64,
        /// Voucher expiration Unix timestamp in seconds.
        expires_at_unix_seconds: u64,
    },
    /// Explicit `VoucherDeduplicationIdentity` was already spent (exact or signature-malleated replay) (`X33`).
    VoucherNonceReplayed {
        /// Already-spent signature-byte-independent deduplication identity.
        deduplication_identity: VoucherDeduplicationIdentity,
    },
    /// Wrapped [`DeploymentIdentityError`] raised during boundary receipt decode.
    DeploymentIdentity(DeploymentIdentityError),
    /// Wrapped [`ClaimVerifierDeclarationError`] raised while constructing boundary envelopes or records.
    DeclarationEnvelope(ClaimVerifierDeclarationError),
    /// Wrapped [`IntentAndVoucherFormsError`] raised while encoding or constructing a voucher product.
    VoucherProduct(IntentAndVoucherFormsError),
    /// Wrapped [`SecretWrapperError`] raised while computing a deterministic substitute signature.
    SecretWrapper(SecretWrapperError),
    /// Wrapped [`SingleUseWrapperError`] raised while digesting or committing single-use proof material.
    SingleUseWrapper(SingleUseWrapperError),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct SubstituteKeyScope {
    pub(super) chain_id: Caip2ChainId,
    pub(super) registry_contract: PrincipalId,
    pub(super) verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) struct SubstituteState {
    pub(super) service_mode: ClaimVerifierSubstituteServiceMode,
    pub(super) initial_next_voucher_nonce: u64,
    pub(super) registered_keys: BTreeMap<SubstituteKeyScope, SubstituteRegisteredKey>,
    pub(super) next_voucher_nonces: BTreeMap<SubstituteKeyScope, u64>,
    pub(super) upstream_catalog: BTreeMap<SubstituteUpstreamCatalogKey, SubstituteUpstreamClaimSet>,
    pub(super) spent_vouchers: BTreeSet<VoucherDeduplicationIdentity>,
    pub(super) issued_voucher_count: usize,
}

/// Stateful in-memory [`crate::port::IClaimVerifierPort`] substitute simulating revocable `VerifierKeys`, key rotation/revocation, First-Finder-independent upstream claim sets, explicit `VoucherNonce` replay, and outer-edge refusals (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04@v2, PC-06@v2, PC-07@v2, XA-11@v2, X33, BRANCH-SUBSTITUTE-NEW-VALID, BRANCH-INVOKE-REQUEST-VOUCHER-ISSUED
/// // Contract: ClaimVerifierPortSubstitute issues CT-CLAIM-VOUCHER-V1 vouchers through IClaimVerifierPort::invoke with monotonic nonces and zero raw proof retention.
/// // Arrange: a default Healthy ClaimVerifierPortSubstitute, RequestVoucher plan, and VoucherRequest payload.
/// // Act: invoke IClaimVerifierPort::invoke and poll the immediately ready Send future once.
/// // Assert: returns Ok(IssuedVoucher) with nonce 1, exposes_raw_proof_material == false, and issued_voucher_count == 1.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use claim_verifier_port::declaration::{
///     ClaimVerifierOutputBody, ClaimVerifierPayloadOverrides,
///     ClaimVerifierPlanParamsConstructorParamsOverrides, build_claim_verifier_payload,
///     build_claim_verifier_plan_params,
/// };
/// use claim_verifier_port::port::{ClaimVerifierPortParams, IClaimVerifierPort};
/// use claim_verifier_port::port_substitute::{
///     ClaimVerifierPortSubstituteOverrides, build_claim_verifier_port_substitute,
/// };
///
/// // Arrange
/// let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides::default());
/// let plan = build_claim_verifier_plan_params(
///     ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
/// );
/// let payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides::default());
///
/// // Act
/// let mut fut = sub.invoke(ClaimVerifierPortParams { plan_params: plan }, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let output = match Future::poll(fut.as_mut(), &mut cx) {
///     Poll::Ready(Ok(out)) => out,
///     Poll::Ready(Err(err)) => panic!("unexpected refusal: {err}"),
///     Poll::Pending => panic!("ready substitute future unexpectedly pending"),
/// };
///
/// // Assert
/// let ClaimVerifierOutputBody::IssuedVoucher(issued) = output.body else {
///     panic!("expected IssuedVoucher");
/// };
/// assert_eq!(issued.deduplication_identity().voucher_nonce().nonce(), 1);
/// assert!(!issued.output_form().exposes_raw_proof_material);
/// assert_eq!(sub.issued_voucher_count(), 1);
/// ```
pub struct ClaimVerifierPortSubstitute {
    pub(super) declaration: ClaimVerifierMemberDeclaration,
    pub(super) bound_signature_schemes: BTreeSet<SignatureSchemeId>,
    pub(super) state: Mutex<SubstituteState>,
}
