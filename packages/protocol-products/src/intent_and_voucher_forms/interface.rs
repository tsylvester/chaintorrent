//! Public domain-separation, `CAIP-2` namespace, signature-width, payload-bound, and versioned frame-ceiling constants, closed domain/encoding-version/namespace/action/proof-class identifiers, `Caip2ChainId`, explicit replay-keying nonces, closed bounded form descriptors, and admission/schema return aliases for [`super`].

use canonical_codec::field_frame::{ByteLengthBounds, FieldFrame, FieldFrameSchema};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
};
use crate::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface_error::IntentAndVoucherFormsError;

/// Domain-separation prefix (`b"CT-SIGNED-INTENT-V1"`) framed ahead of unsigned signed-intent transcripts (`BS32`, `LC-13@v2`, `X33@v2`).
pub const SIGNED_INTENT_DOMAIN_TAG: &[u8] = b"CT-SIGNED-INTENT-V1";

/// Signing-only `WalletConnect v2` RPC method (`"ct_signIntent"`) for `CAIP-2` `chainpq:<chain_id>` `512`-bit `ML-DSA-87` intents over `64`-byte principals (`BS32`).
pub const CHAIN_PQ_SIGN_INTENT_WALLET_METHOD: &str = "ct_signIntent";

/// Schema tag (`b"CT-CLAIM-VOUCHER-V1"`) framed ahead of unsigned claim-voucher preimages (`PC-03@v2`, `X33@v2`).
pub const CLAIM_VOUCHER_SCHEMA_TAG: &[u8] = b"CT-CLAIM-VOUCHER-V1";

/// Mandatory `FIPS 204` `ML-DSA-87` signing context (`b"chaintorrent.claim-voucher.v1"`) for claim-voucher attestations (`PC-03@v2`).
pub const CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT: &[u8] = b"chaintorrent.claim-voucher.v1";

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to [`boundary_wrappers::single_use_wrapper::SingleUseWrapper::keyed_digest`].
pub const INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.intent-and-voucher.digest.v1";

/// Inclusive minimum ASCII byte length (`3 + 1 + 1 = 5`) of a `CAIP-2` `<namespace>:<reference>` chain identifier (`BS32`).
pub const MIN_CAIP2_CHAIN_ID_BYTES: usize = 5;

/// Inclusive maximum ASCII byte length (`8 + 1 + 32 = 41`) of a `CAIP-2` `<namespace>:<reference>` chain identifier (`BS32`).
pub const MAX_CAIP2_CHAIN_ID_BYTES: usize = 41;

/// Canonical byte width of `EIP-712` domain-separator and struct-hash `bytes32` digests (`32`).
pub const EIP712_HASH_BYTES: usize = 32;

/// Inclusive minimum byte length of a signed-intent call payload (`1`).
pub const MIN_INTENT_CALL_PAYLOAD_BYTES: usize = 1;

/// Inclusive maximum byte length of a signed-intent call payload (`1_572_864`, 1.5 MiB).
pub const MAX_INTENT_CALL_PAYLOAD_BYTES: usize = 1_572_864;

/// Exact `FIPS 204` `ML-DSA-65` signature byte length (`3_309`).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3_309;

/// Exact `RFC 8032` `Ed25519` signature byte length (`64`).
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// Inclusive minimum `secp256k1` compact signature byte length (`64`).
pub const MIN_SECP256K1_SIGNATURE_BYTES: usize = 64;

/// Inclusive maximum `secp256k1` recoverable `r || s || v` signature byte length (`65`).
pub const MAX_SECP256K1_SIGNATURE_BYTES: usize = 65;

/// Inclusive minimum `ECDSA-P256` raw `(r || s)` signature byte length (`64`).
pub const MIN_ECDSA_P256_SIGNATURE_BYTES: usize = 64;

/// Inclusive maximum `ECDSA-P256` DER-encoded signature byte length (`72`).
pub const MAX_ECDSA_P256_SIGNATURE_BYTES: usize = 72;

/// Inclusive minimum `ECDSA-P384` raw `(r || s)` signature byte length (`96`).
pub const MIN_ECDSA_P384_SIGNATURE_BYTES: usize = 96;

/// Inclusive maximum `ECDSA-P384` DER-encoded signature byte length (`104`).
pub const MAX_ECDSA_P384_SIGNATURE_BYTES: usize = 104;

/// Inclusive minimum classical signature byte length across `{Ed25519, Secp256k1, EcdsaP256, EcdsaP384}` (`64`).
pub const MIN_CLASSICAL_SIGNATURE_BYTES: usize = 64;

/// Inclusive maximum classical signature byte length across `{Ed25519, Secp256k1, EcdsaP256, EcdsaP384}` (`104`).
pub const MAX_CLASSICAL_SIGNATURE_BYTES: usize = 104;

/// Inclusive minimum `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite signature byte length (`4_723`).
pub const MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES: usize = 4_723;

/// Inclusive maximum `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite signature byte length (`4_731`).
pub const MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES: usize = 4_731;

/// Inclusive minimum `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite signature byte length (`3_405`).
pub const MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES: usize = 3_405;

/// Inclusive maximum `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite signature byte length (`3_413`).
pub const MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES: usize = 3_413;

/// Inclusive minimum signature byte length across all closed [`crate::key_commitment::SignatureSchemeId`] variants (`64`).
pub const MIN_SIGNATURE_BYTES: usize = 64;

/// Inclusive maximum signature byte length across all closed [`crate::key_commitment::SignatureSchemeId`] variants (`4_731`).
pub const MAX_SIGNATURE_BYTES: usize = 4_731;

/// Maximum inner canonical `32`-byte-word EVM ABI frame byte length of an `EvmEip712` [`super::SignedIntentProduct`] (`1_578_080`).
pub const MAX_EVM_SIGNED_INTENT_ABI_BYTES: usize = 1_578_080;

/// Maximum `1`-byte-version-prefixed encoded byte length of an `EvmEip712` [`super::SignedIntentProduct`] (`1_578_081`).
pub const MAX_EVM_SIGNED_INTENT_ENCODED_BYTES: usize =
    ENCODING_VERSION_TAG_BYTES + MAX_EVM_SIGNED_INTENT_ABI_BYTES;

/// Maximum inner canonical `32`-byte-word EVM ABI frame byte length of a `PqNativeMlDsa87` [`super::SignedIntentProduct`] (`1_578_048`).
pub const MAX_PQ_SIGNED_INTENT_ABI_BYTES: usize = 1_578_048;

/// Maximum `1`-byte-version-prefixed encoded byte length of a `PqNativeMlDsa87` [`super::SignedIntentProduct`] (`1_578_049`).
pub const MAX_PQ_SIGNED_INTENT_ENCODED_BYTES: usize =
    ENCODING_VERSION_TAG_BYTES + MAX_PQ_SIGNED_INTENT_ABI_BYTES;

/// Maximum canonical `32`-byte-word EVM ABI encoded byte length of an unsigned [`super::SignedIntentView`] transcript frame (`1_573_440`).
pub const MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES: usize = 1_573_440;

/// Maximum inner canonical `32`-byte-word EVM ABI frame byte length of a `BaseDualSigned` [`super::ClaimVoucherProduct`] (`5_632`).
pub const MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES: usize = 5_632;

/// Maximum `1`-byte-version-prefixed encoded byte length of a `BaseDualSigned` [`super::ClaimVoucherProduct`] (`5_633`).
pub const MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES: usize =
    ENCODING_VERSION_TAG_BYTES + MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES;

/// Exact inner canonical `32`-byte-word EVM ABI frame byte length of a `PqPureMlDsa87` [`super::ClaimVoucherProduct`] (`5_344`).
pub const PQ_CLAIM_VOUCHER_ABI_BYTES: usize = 5_344;

/// Exact `1`-byte-version-prefixed encoded byte length of a `PqPureMlDsa87` [`super::ClaimVoucherProduct`] (`5_345`).
pub const PQ_CLAIM_VOUCHER_ENCODED_BYTES: usize =
    ENCODING_VERSION_TAG_BYTES + PQ_CLAIM_VOUCHER_ABI_BYTES;

/// Maximum canonical `32`-byte-word EVM ABI encoded byte length of an unsigned [`super::ClaimVoucherView`] `CT-CLAIM-VOUCHER-V1` preimage frame (`704`).
pub const MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES: usize = 704;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DigestContextDimensions {
    pub(super) context_len_u32: u32,
    pub(super) framed_capacity: usize,
}

pub(super) type InternalDigestContextDimensionsReturn =
    Result<DigestContextDimensions, IntentAndVoucherFormsError>;

pub(super) type InternalAdmissionReturn<T> = Result<T, IntentAndVoucherFormsError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, IntentAndVoucherFormsError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, IntentAndVoucherFormsError>;
pub(super) type InternalUnitReturn = Result<(), IntentAndVoucherFormsError>;
pub(super) type InternalBytes20Return =
    Result<[u8; EVM_PRINCIPAL_ID_BYTES], IntentAndVoucherFormsError>;
pub(super) type InternalBytes32Return = Result<[u8; EIP712_HASH_BYTES], IntentAndVoucherFormsError>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], IntentAndVoucherFormsError>;
pub(super) type InternalU8Return = Result<u8, IntentAndVoucherFormsError>;
pub(super) type InternalU16Return = Result<u16, IntentAndVoucherFormsError>;
pub(super) type InternalU64Return = Result<u64, IntentAndVoucherFormsError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type RawEncodingStrategy = BoxedStrategy<Vec<u8>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Bytes20Strategy = BoxedStrategy<[u8; EVM_PRINCIPAL_ID_BYTES]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Bytes32Strategy = BoxedStrategy<[u8; EIP712_HASH_BYTES]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Bytes64Strategy = BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]>;

/// Standalone function type for [`super::signature_byte_bounds_for_scheme`].
pub type SignatureByteBoundsForSchemeFn = fn(SignatureSchemeId) -> ByteLengthBounds;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DistinctBytes20Pair {
    pub(super) registry_contract: [u8; EVM_PRINCIPAL_ID_BYTES],
    pub(super) claimant_identity: [u8; EVM_PRINCIPAL_ID_BYTES],
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type DistinctBytes20PairStrategy = BoxedStrategy<DistinctBytes20Pair>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DistinctBytes64Pair {
    pub(super) first: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) second: [u8; BYTES64_IDENTIFIER_BYTES],
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type DistinctBytes64PairStrategy = BoxedStrategy<DistinctBytes64Pair>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct VoucherValidityWindowSample {
    pub(super) issued_at_unix_seconds: u64,
    pub(super) expires_at_unix_seconds: u64,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type VoucherValidityWindowStrategy = BoxedStrategy<VoucherValidityWindowSample>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ClassicalSchemeSignatureSample {
    pub(super) scheme_id: SignatureSchemeId,
    pub(super) signature_bytes: Vec<u8>,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type ClassicalSchemeSignatureStrategy = BoxedStrategy<ClassicalSchemeSignatureSample>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntentAndVoucherDomain {
    /// Domain of [`IntentAndVoucherDomain`] itself (`"domain"`, `1`).
    Domain,
    /// Domain of [`IntentAndVoucherEncodingVersion`] (`"encoding_version"`, `2`).
    EncodingVersion,
    /// Domain of [`Caip2ChainNamespace`] (`"caip2_chain_namespace"`, `3`).
    Caip2ChainNamespace,
    /// Domain of [`IntentActionKind`] (`"intent_action"`, `4`).
    IntentAction,
    /// Domain of [`ClaimProofClassIdentifier`] (`"claim_proof_class"`, `5`).
    ClaimProofClass,
    /// Domain of [`SignedIntentFormDescriptor`] (`"signed_intent_form"`, `6`).
    SignedIntentForm,
    /// Domain of [`ClaimVoucherFormDescriptor`] (`"claim_voucher_form"`, `7`).
    ClaimVoucherForm,
}

/// Two-arm boundary admission return type for [`IntentAndVoucherDomain`].
pub type IntentAndVoucherDomainAdmissionReturn =
    Result<IntentAndVoucherDomain, IntentAndVoucherFormsError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntentAndVoucherEncodingVersion {
    /// Initial `1`-byte versioned `32`-byte-word `EvmAbiCodec` encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`IntentAndVoucherEncodingVersion`].
pub type IntentAndVoucherEncodingVersionAdmissionReturn =
    Result<IntentAndVoucherEncodingVersion, IntentAndVoucherFormsError>;

/// Closed `CAIP-2` chain namespace identifier scoping `Base` `EIP-1193`/`EIP-712` vs `Chain_PQ` `ct_signIntent` external wallet signing (`BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Caip2ChainNamespace {
    /// `Base` EVM `CAIP-2` chain namespace (`"eip155"`, wire code `1_u8`).
    Eip155,
    /// `Chain_PQ` post-quantum `CAIP-2` chain namespace (`"chainpq"`, wire code `2_u8`).
    ChainPq,
}

/// Two-arm boundary admission return type for [`Caip2ChainNamespace`].
pub type Caip2ChainNamespaceAdmissionReturn =
    Result<Caip2ChainNamespace, IntentAndVoucherFormsError>;

/// Constructor parameters for [`Caip2ChainId::try_new`] (`BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Caip2ChainIdConstructorParams {
    /// Closed `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub namespace: Caip2ChainNamespace,
    /// Non-zero numeric chain identifier (`>= 1`).
    pub chain_id: u64,
}

/// Two-arm boundary admission return type for [`Caip2ChainId::try_new`], [`Caip2ChainId::try_from_caip2_text`], [`SignedIntentFormDescriptor::admit_caip2_chain_id`], and [`super::SignedIntentView::caip2_chain_id`].
pub type Caip2ChainIdAdmissionReturn = Result<Caip2ChainId, IntentAndVoucherFormsError>;

/// Validated `CAIP-2` `<namespace>:<chain_id>` chain identifier enforcing `eip155:<chain_id>` vs `chainpq:<chain_id>` external wallet isolation (`BS32@v2`).
///
/// # Examples
///
/// ```
/// // Covers: BS32@v2, XA-01@v2, BRANCH-CAIP2-CHAIN-ID-TRY-NEW-VALID, BRANCH-CAIP2-CHAIN-ID-PARSE-VALID-AND-PROJECTION, BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER
/// // Contract: Caip2ChainId::try_new and try_from_caip2_text construct and parse canonical eip155:<chain_id> and chainpq:<chain_id> identifiers without leading zeros, and derived Ord orders by (namespace, chain_id) numerically across BTreeSet.
/// // Arrange: Caip2ChainIdConstructorParams for ChainPq chain_id 512001 and Eip155 chain_id 2, plus untrusted strings "eip155:10" and "eip155:8453".
/// // Act: construct pq_chain and base_two via try_new, parse base_ten and base_chain via try_from_caip2_text, and collect unsorted identifiers with a duplicate into BTreeSet.
/// // Assert: projections return exact namespaces, chain IDs, decimal references, and formatted CAIP-2 text, numeric Ord ranks eip155:2 < eip155:10 < chainpq:512001, and BTreeSet deduplicates into canonical (namespace, chain_id) order.
/// use std::collections::BTreeSet;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
///     IntentAndVoucherFormsError,
/// };
///
/// // Arrange
/// let pq_params = Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::ChainPq,
///     chain_id: 512_001,
/// };
/// let base_two_params = Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 2,
/// };
///
/// // Act
/// let pq_chain = Caip2ChainId::try_new(pq_params)?;
/// let base_two = Caip2ChainId::try_new(base_two_params)?;
/// let base_ten = Caip2ChainId::try_from_caip2_text("eip155:10")?;
/// let base_chain = Caip2ChainId::try_from_caip2_text("eip155:8453")?;
/// let ordered: Vec<Caip2ChainId> = BTreeSet::from([
///     pq_chain.clone(),
///     base_ten.clone(),
///     base_chain.clone(),
///     base_two.clone(),
///     base_chain.clone(),
/// ])
/// .into_iter()
/// .collect();
///
/// // Assert
/// assert_eq!(pq_chain.namespace(), Caip2ChainNamespace::ChainPq);
/// assert_eq!(pq_chain.chain_id(), 512_001);
/// assert_eq!(pq_chain.reference(), "512001");
/// assert_eq!(pq_chain.as_caip2_text(), "chainpq:512001");
/// assert_eq!(base_chain.namespace(), Caip2ChainNamespace::Eip155);
/// assert_eq!(base_chain.chain_id(), 8_453);
/// assert_eq!(base_chain.to_string(), "eip155:8453");
/// assert!(base_two < base_ten);
/// assert!(base_ten < pq_chain);
/// assert_eq!(ordered, vec![base_two, base_ten, base_chain, pq_chain]);
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Caip2ChainId {
    pub(super) namespace: Caip2ChainNamespace,
    pub(super) chain_id: u64,
    pub(super) reference: String,
    pub(super) caip2_text: String,
}

/// Closed signed-intent account, entitlement, settlement, and registry action classification (`LC-13@v2`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v2, XA-01@v2, BRANCH-IDENTIFIER-SPELLING-CODE-AND-POLICY@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-U8-WIRE-CODE-ADMIT-KNOWN@v2
/// // Contract: IntentActionKind::requires_control_branch returns true solely for the five control-branch account mutations and round-trips canonical spellings and u8 wire codes.
/// // Arrange: control-branch RotatePqKeyCommitment and operational Lock variants.
/// // Act: inspect requires_control_branch, name, wire_code, try_from_name, and try_from_wire_code.
/// // Assert: RotatePqKeyCommitment requires control branch ("rotate_pq_key_commitment", 2) while Lock does not ("lock", 11), and both admit round-trip.
/// use protocol_products::intent_and_voucher_forms::{
///     IntentActionKind, IntentAndVoucherFormsError,
/// };
///
/// // Arrange
/// let control = IntentActionKind::RotatePqKeyCommitment;
/// let operational = IntentActionKind::Lock;
///
/// // Act
/// let control_flag = control.requires_control_branch();
/// let operational_flag = operational.requires_control_branch();
/// let by_name = IntentActionKind::try_from_name(control.name())?;
/// let by_code = IntentActionKind::try_from_wire_code(operational.wire_code())?;
///
/// // Assert
/// assert!(control_flag);
/// assert!(!operational_flag);
/// assert_eq!(control.name(), "rotate_pq_key_commitment");
/// assert_eq!(control.wire_code(), 2_u8);
/// assert_eq!(operational.name(), "lock");
/// assert_eq!(operational.wire_code(), 11_u8);
/// assert_eq!(by_name, control);
/// assert_eq!(by_code, operational);
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntentActionKind {
    /// Control-branch handshake key-commitment binding (`"bind_handshake_key"`, `1`).
    BindHandshakeKey,
    /// Control-branch post-quantum anchor key-commitment rotation (`"rotate_pq_key_commitment"`, `2`).
    RotatePqKeyCommitment,
    /// Control-branch device signer admission (`"admit_device"`, `3`).
    AdmitDevice,
    /// Control-branch device permission rescoping (`"rescope_device"`, `4`).
    RescopeDevice,
    /// Control-branch device signer revocation (`"revoke_device"`, `5`).
    RevokeDevice,
    /// Operational envelope recipient-key registration (`"register_envelope_keys"`, `6`).
    RegisterEnvelopeKeys,
    /// Operational holder grant request submission (`"request_grants"`, `7`).
    RequestGrants,
    /// Operational holder grant request withdrawal (`"withdraw_grant_requests"`, `8`).
    WithdrawGrantRequests,
    /// Operational entitlement grant issuance (`"grant"`, `9`).
    Grant,
    /// Operational priced entitlement mint (`"mint"`, `10`).
    Mint,
    /// Operational delivery payment lock (`"lock"`, `11`).
    Lock,
    /// Operational verified delivery settlement (`"deliver"`, `12`).
    Deliver,
    /// Operational lapsed delivery lock withdrawal (`"withdraw_lapsed_lock"`, `13`).
    WithdrawLapsedLock,
    /// Operational replacement delivery or capsule update (`"replace"`, `14`).
    Replace,
    /// Operational asset registration (`"register_asset"`, `15`).
    RegisterAsset,
    /// Operational deployment registration (`"register_deployment"`, `16`).
    RegisterDeployment,
    /// Operational verification sidecar attachment (`"add_sidecar"`, `17`).
    AddSidecar,
    /// Operational cryptographic parameter-set registration (`"register_parameter_set"`, `18`).
    RegisterParameterSet,
    /// Operational parameter-set retirement (`"retire_parameter_set"`, `19`).
    RetireParameterSet,
    /// Operational publisher claim escrow registration (`"register_escrow"`, `20`).
    RegisterEscrow,
    /// Operational publisher escrow voucher claim (`"claim_escrow"`, `21`).
    ClaimEscrow,
    /// Operational authority transfer (`"transfer_authority"`, `22`).
    TransferAuthority,
    /// Operational publisher source-key rotation (`"rotate_source_key"`, `23`).
    RotateSourceKey,
    /// Operational publisher source-key revocation (`"revoke_source_key"`, `24`).
    RevokeSourceKey,
    /// Operational claim-verifier key rotation (`"rotate_verifier_key"`, `25`).
    RotateVerifierKey,
    /// Operational claim-verifier key revocation (`"revoke_verifier_key"`, `26`).
    RevokeVerifierKey,
}

/// Two-arm boundary admission return type for [`IntentActionKind`].
pub type IntentActionKindAdmissionReturn = Result<IntentActionKind, IntentAndVoucherFormsError>;

/// Closed publisher claim-proof class identifier ordered by cryptographic attestation strength (`PC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03@v2, BRANCH-IDENTIFIER-SPELLING-CODE-AND-POLICY@v2
/// // Contract: ClaimProofClassIdentifier::strength_rank orders Provenance (2) strictly above MaintainerOauth (1).
/// // Arrange: ClaimProofClassIdentifier::Provenance and ClaimProofClassIdentifier::MaintainerOauth.
/// // Act: read name, wire_code, and strength_rank on both variants.
/// // Assert: Provenance rank (2) exceeds MaintainerOauth rank (1) with distinct snake-case spellings and wire codes.
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
///
/// // Arrange
/// let provenance = ClaimProofClassIdentifier::Provenance;
/// let oauth = ClaimProofClassIdentifier::MaintainerOauth;
///
/// // Act
/// let provenance_rank = provenance.strength_rank();
/// let oauth_rank = oauth.strength_rank();
///
/// // Assert
/// assert_eq!(provenance.name(), "provenance");
/// assert_eq!(provenance.wire_code(), 1_u8);
/// assert_eq!(oauth.name(), "maintainer_oauth");
/// assert_eq!(oauth.wire_code(), 2_u8);
/// assert_eq!(provenance_rank, 2_u8);
/// assert_eq!(oauth_rank, 1_u8);
/// assert!(provenance_rank > oauth_rank);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimProofClassIdentifier {
    /// Cryptographic build/release provenance proof (`"provenance"`, wire code `1`, strength rank `2`).
    Provenance,
    /// Maintainer OAuth ownership proof (`"maintainer_oauth"`, wire code `2`, strength rank `1`).
    MaintainerOauth,
}

/// Two-arm boundary admission return type for [`ClaimProofClassIdentifier`].
pub type ClaimProofClassIdentifierAdmissionReturn =
    Result<ClaimProofClassIdentifier, IntentAndVoucherFormsError>;

/// Constructor parameters for [`IntentNonce::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntentNonceConstructorParams {
    /// Explicit replay-keying mode (must equal [`ReplayKeyingModeIdentifier::IntentCounter`], `X33`).
    pub replay_mode: ReplayKeyingModeIdentifier,
    /// Monotonic per-account sequence counter (`0..=u64::MAX`).
    pub counter: u64,
}

/// Two-arm return type for [`IntentNonce::try_new`] and [`IntentNonce::checked_next`].
pub type IntentNonceTryNewReturn = Result<IntentNonce, IntentAndVoucherFormsError>;

/// Validated explicit monotonic signed-intent account replay sequence counter (`LC-13@v2`, `X33@v2`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v2, X33@v2, BRANCH-INTENT-NONCE-VALID, BRANCH-INTENT-NONCE-CHECKED-NEXT-SUCCESS@v2
/// // Contract: IntentNonce::try_new enforces ReplayKeyingModeIdentifier::IntentCounter and checked_next advances monotonically by 1.
/// // Arrange: IntentNonceConstructorParams with IntentCounter and counter 41.
/// // Act: construct IntentNonce and advance via checked_next.
/// // Assert: initial counter is 41, replay_mode is IntentCounter, and successor counter is 42.
/// use protocol_products::intent_and_voucher_forms::{
///     IntentAndVoucherFormsError, IntentNonce, IntentNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let params = IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 41,
/// };
///
/// // Act
/// let nonce = IntentNonce::try_new(params)?;
/// let next = nonce.checked_next()?;
///
/// // Assert
/// assert_eq!(nonce.counter(), 41);
/// assert_eq!(nonce.replay_mode(), ReplayKeyingModeIdentifier::IntentCounter);
/// assert_eq!(next.counter(), 42);
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntentNonce {
    pub(super) counter: u64,
}

/// Constructor parameters for [`VoucherNonce::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VoucherNonceConstructorParams {
    /// Explicit replay-keying mode (must equal [`ReplayKeyingModeIdentifier::VoucherIdentifier`], `X33`).
    pub replay_mode: ReplayKeyingModeIdentifier,
    /// Non-zero claim-voucher replay identifier (`>= 1`).
    pub nonce: u64,
}

/// Two-arm return type for [`VoucherNonce::try_new`].
pub type VoucherNonceTryNewReturn = Result<VoucherNonce, IntentAndVoucherFormsError>;

/// Validated explicit non-zero signed claim-voucher replay identifier (`PC-03@v2`, `X33@v2`, `XA-01@v2`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03@v2, X33@v2, XA-01@v2, BRANCH-VOUCHER-NONCE-ZERO-REFUSAL, BRANCH-VOUCHER-NONCE-VALID
/// // Contract: VoucherNonce::try_new refuses uninitialized zero nonces and admits positive nonces under VoucherIdentifier mode.
/// // Arrange: one zero VoucherNonceConstructorParams and one positive VoucherNonceConstructorParams (nonce 7).
/// // Act: invoke VoucherNonce::try_new on both parameter values.
/// // Assert: zero returns Err(ZeroVoucherNonce) and nonce 7 succeeds with replay_mode VoucherIdentifier.
/// use protocol_products::intent_and_voucher_forms::{
///     IntentAndVoucherFormsError, VoucherNonce, VoucherNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let zero_params = VoucherNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     nonce: 0,
/// };
/// let valid_params = VoucherNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     nonce: 7,
/// };
///
/// // Act
/// let zero_outcome = VoucherNonce::try_new(zero_params);
/// let valid_nonce = VoucherNonce::try_new(valid_params)?;
///
/// // Assert
/// assert_eq!(zero_outcome, Err(IntentAndVoucherFormsError::ZeroVoucherNonce));
/// assert_eq!(valid_nonce.nonce(), 7);
/// assert_eq!(valid_nonce.replay_mode(), ReplayKeyingModeIdentifier::VoucherIdentifier);
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoucherNonce {
    pub(super) nonce: u64,
}

/// Two-arm return type for [`SignedIntentFormDescriptor::schema`] and [`ClaimVoucherFormDescriptor::schema`].
pub type IntentVoucherFormSchemaReturn = Result<FieldFrameSchema, IntentAndVoucherFormsError>;

/// Closed bounded form descriptor for [`super::SignedIntentProduct`] (`LC-13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignedIntentFormDescriptor {
    /// `EIP-712` EVM signed-intent form (`"signed_intent_evm_eip712"`, wire code `1`, `EvmBytes20` principals).
    EvmEip712,
    /// Post-quantum pure `ML-DSA-87` signed-intent form (`"signed_intent_pq_native_ml_dsa_87"`, wire code `2`, `ProtocolBytes64` principals).
    PqNativeMlDsa87,
}

/// Two-arm boundary admission return type for [`SignedIntentFormDescriptor`].
pub type SignedIntentFormDescriptorAdmissionReturn =
    Result<SignedIntentFormDescriptor, IntentAndVoucherFormsError>;

/// Closed bounded form descriptor for [`super::ClaimVoucherProduct`] (`PC-03`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVoucherFormDescriptor {
    /// `Base` dual-signed (`ML-DSA-87` + classical) claim-voucher form (`"claim_voucher_base_dual_signed"`, wire code `1`, `EvmBytes20` principals).
    BaseDualSigned,
    /// Post-quantum pure `ML-DSA-87` claim-voucher form (`"claim_voucher_pq_pure_ml_dsa_87"`, wire code `2`, `ProtocolBytes64` principals).
    PqPureMlDsa87,
}

/// Two-arm boundary admission return type for [`ClaimVoucherFormDescriptor`].
pub type ClaimVoucherFormDescriptorAdmissionReturn =
    Result<ClaimVoucherFormDescriptor, IntentAndVoucherFormsError>;
