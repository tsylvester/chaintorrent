//! Public typed views, move-only single-use boundary product wrappers, constructor and receipt parameters, pre-effect commit errors, and product return aliases for [`super`].

use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use crate::key_commitment::SignatureSchemeId;
use crate::merkle_commitment::MerkleRoot;

use super::interface::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, EIP712_HASH_BYTES, IntentActionKind,
    IntentNonce, SignedIntentFormDescriptor, VoucherNonce,
};
use super::interface_error::IntentAndVoucherFormsError;

/// Two-arm return type for [`SignedIntentView::encode_unsigned_frame`] and [`ClaimVoucherView::encode_unsigned_voucher_preimage`].
pub type UnsignedFrameEncodeReturn = Result<Vec<u8>, IntentAndVoucherFormsError>;

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters consumed by [`SignedIntentProduct::keyed_digest`] and [`ClaimVoucherProduct::keyed_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntentVoucherKeyedDigestParams<'a> {
    /// `KMAC256` PRF key slice delegated to [`SingleUseWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=crate::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest outcome returned by [`SignedIntentProduct::keyed_digest`] and [`ClaimVoucherProduct::keyed_digest`].
pub type IntentVoucherKeyedDigestReturn = Result<KeyedDigest, IntentAndVoucherFormsError>;

/// Two-arm borrowed slice outcome returned by [`SignedIntentProduct::expose_for_custody`] and [`ClaimVoucherProduct::expose_for_custody`].
pub type IntentVoucherCustodyBytesReturn<'a> = Result<&'a [u8], IntentAndVoucherFormsError>;

/// Typed `EIP-712` EVM signed-intent view variant of [`SignedIntentView`] (`LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmSignedIntentView {
    /// Non-zero target EVM chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero `20`-byte target EVM contract principal.
    pub target_contract: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Non-zero `20`-byte acting account identity principal.
    pub acting_identity: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Closed signed-intent action classification (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Explicit monotonic signed account sequence counter (`X33`).
    pub intent_nonce: IntentNonce,
    /// Non-zero intent expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-zero `32`-byte `EIP-712` domain separator digest.
    pub eip712_domain_separator: [u8; EIP712_HASH_BYTES],
    /// Non-zero `32`-byte `EIP-712` typed-data struct hash.
    pub eip712_struct_hash: [u8; EIP712_HASH_BYTES],
    /// Non-empty call payload bounded to `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
    pub call_payload: Vec<u8>,
    /// Closed signer [`SignatureSchemeId`].
    pub signer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte device or authority signer public-key commitment (`LC-13`).
    pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero signature bytes within `signature_byte_bounds_for_scheme(signer_scheme)`.
    pub signature_bytes: Vec<u8>,
}

/// Typed post-quantum `ML-DSA-87` native signed-intent view variant of [`SignedIntentView`] (`LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignedIntentView {
    /// Non-zero target chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero `64`-byte target protocol contract principal.
    pub target_contract: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte acting protocol account identity principal.
    pub acting_identity: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed signed-intent action classification (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Explicit monotonic signed account sequence counter (`X33`).
    pub intent_nonce: IntentNonce,
    /// Non-zero intent expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-zero `64`-byte unsigned intent digest.
    pub unsigned_intent_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-empty call payload bounded to `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
    pub call_payload: Vec<u8>,
    /// Post-quantum rotation/authority signer scheme ([`SignatureSchemeId::MlDsa87`], `X33`).
    pub signer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte `ML-DSA-87` signer public-key commitment.
    pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `4,627`-byte `FIPS 204` `ML-DSA-87` signature bytes.
    pub signature_bytes: Vec<u8>,
}

/// Closed typed view projected from or encoded into a [`SignedIntentProduct`] (`LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedIntentView {
    /// `EIP-712` EVM signed-intent view ([`SignedIntentFormDescriptor::EvmEip712`]).
    EvmEip712(EvmSignedIntentView),
    /// Pure `ML-DSA-87` post-quantum native signed-intent view ([`SignedIntentFormDescriptor::PqNativeMlDsa87`]).
    PqNativeMlDsa87(PqSignedIntentView),
}

/// Typed `Base` dual-signed (`ML-DSA-87` + classical) `CT-CLAIM-VOUCHER-V1` claim-voucher view variant of [`ClaimVoucherView`] (`PC-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseDualSignedClaimVoucherView {
    /// Non-zero target EVM chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero `20`-byte target EVM claim-registry contract principal.
    pub registry_contract: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Explicit non-zero signed claim-voucher replay identifier (`>= 1`, `X33`).
    pub voucher_nonce: VoucherNonce,
    /// Non-zero `64`-byte claim-verifier logical key identifier (`(verifier_key_id, voucher_nonce)` spend tuple).
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `20`-byte claimant account principal (`claimant_identity != registry_contract`).
    pub claimant_identity: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Non-zero `64`-byte claimant `ML-DSA-87` post-quantum anchor key commitment.
    pub claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte claimant cryptographic parameter-set digest.
    pub claimant_param_set_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed publisher claim-proof class (`PC-03`).
    pub proof_class: ClaimProofClassIdentifier,
    /// Non-zero `CtMerkle512_4kV1` claim-set Merkle root (`PC-03`).
    pub claim_set_root: MerkleRoot,
    /// Non-zero voucher issuance timestamp in Unix seconds (`>= 1`).
    pub issued_at_unix_seconds: u64,
    /// Voucher expiration timestamp in Unix seconds (`> issued_at_unix_seconds`).
    pub expires_at_unix_seconds: u64,
    /// Primary post-quantum verifier scheme ([`SignatureSchemeId::MlDsa87`], `PC-03`, `X33`).
    pub pq_verifier_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte `ML-DSA-87` verifier public-key commitment.
    pub pq_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `4,627`-byte `ML-DSA-87` signature (`ctx = "chaintorrent.claim-voucher.v1"`).
    pub mldsa87_signature: Vec<u8>,
    /// Non-zero `64`-byte secondary classical verifier key identifier.
    pub classical_verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Secondary classical verifier scheme (`!is_post_quantum_or_hybrid()`).
    pub classical_verifier_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte classical verifier public-key commitment (`!= pq_verifier_key_commitment`).
    pub classical_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero classical signature within `signature_byte_bounds_for_scheme(classical_verifier_scheme)`.
    pub classical_signature: Vec<u8>,
}

/// Typed pure `ML-DSA-87` post-quantum `CT-CLAIM-VOUCHER-V1` claim-voucher view variant of [`ClaimVoucherView`] (`PC-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqClaimVoucherView {
    /// Non-zero target chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero `64`-byte target protocol claim-registry contract principal.
    pub registry_contract: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Explicit non-zero signed claim-voucher replay identifier (`>= 1`, `X33`).
    pub voucher_nonce: VoucherNonce,
    /// Non-zero `64`-byte claim-verifier logical key identifier (`(verifier_key_id, voucher_nonce)` spend tuple).
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte claimant protocol principal (`claimant_identity != registry_contract`).
    pub claimant_identity: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte claimant `ML-DSA-87` post-quantum anchor key commitment.
    pub claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte claimant cryptographic parameter-set digest.
    pub claimant_param_set_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed publisher claim-proof class (`PC-03`).
    pub proof_class: ClaimProofClassIdentifier,
    /// Non-zero `CtMerkle512_4kV1` claim-set Merkle root (`PC-03`).
    pub claim_set_root: MerkleRoot,
    /// Non-zero voucher issuance timestamp in Unix seconds (`>= 1`).
    pub issued_at_unix_seconds: u64,
    /// Voucher expiration timestamp in Unix seconds (`> issued_at_unix_seconds`).
    pub expires_at_unix_seconds: u64,
    /// Post-quantum verifier scheme ([`SignatureSchemeId::MlDsa87`], `PC-03`, `X33`).
    pub pq_verifier_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte `ML-DSA-87` verifier public-key commitment.
    pub pq_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `4,627`-byte `ML-DSA-87` signature (`ctx = "chaintorrent.claim-voucher.v1"`).
    pub mldsa87_signature: Vec<u8>,
}

/// Closed typed view projected from or encoded into a [`ClaimVoucherProduct`] (`PC-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimVoucherView {
    /// `Base` dual-signed (`ML-DSA-87` + classical) claim-voucher view ([`ClaimVoucherFormDescriptor::BaseDualSigned`]).
    BaseDualSigned(BaseDualSignedClaimVoucherView),
    /// Pure `ML-DSA-87` post-quantum claim-voucher view ([`ClaimVoucherFormDescriptor::PqPureMlDsa87`]).
    PqPureMlDsa87(PqClaimVoucherView),
}

/// Form-encoder input parameters for [`SignedIntentProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIntentConstructorParams {
    /// Target signed-intent form descriptor.
    pub form_descriptor: SignedIntentFormDescriptor,
    /// Typed signed-intent view matching `form_descriptor`.
    pub view: SignedIntentView,
}

/// Receipt-decoder conformance parameters for [`SignedIntentProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedIntentReceiptParams {
    /// Expected signed-intent form descriptor accepted by the consumer.
    pub accepted_form: SignedIntentFormDescriptor,
}

/// Two-arm form-encoder return type for [`SignedIntentProduct::try_new`].
pub type SignedIntentProductTryNewReturn = Result<SignedIntentProduct, IntentAndVoucherFormsError>;

/// Two-arm receipt-decoder return type for [`SignedIntentProduct::decode_receipt`].
pub type SignedIntentProductDecodeReceiptReturn =
    Result<SignedIntentView, IntentAndVoucherFormsError>;

/// Move-only single-use signed-intent boundary product pairing [`SignedIntentFormDescriptor`] with a private `IntentAndVoucherEncodingVersion::V1`-prefixed canonical `EvmAbiCodec` encoding inside [`SingleUseWrapper`] custody (`BS32@v3`, `LC-13@v2`, `X33@v2`).
///
/// # Examples
///
/// ```
/// // Covers: BS32@v3, LC-13@v2, X33@v2, XA-01@v3, BRANCH-SIGNED-INTENT-ENCODE-VALID@v2, BRANCH-SIGNED-INTENT-DECODE-VALID@v2, BRANCH-SIGNED-INTENT-UNSIGNED-FRAME-VALID@v2, BRANCH-PRODUCT-COMMIT-ADMITTED@v2
/// // Contract: SignedIntentProduct::try_new encodes an EvmEip712 signed intent into non-cloneable PublicUnscoped SingleUseWrapper custody, decode_receipt borrows without consumption, caip2_chain_id projects eip155:<chain_id>, encode_unsigned_frame binds SIGNED_INTENT_DOMAIN_TAG and CAIP-2 namespace while staying invariant across signature bytes, and commit consumes once.
/// // Arrange: baseline EvmSignedIntentView (counter 9), a signature-mutated twin, and a nonce-advanced counterfactual (counter 10).
/// // Act: encode the baseline view into SignedIntentProduct, borrow-decode via decode_receipt, inspect caip2_chain_id, compute encode_unsigned_frame across all three views, and commit under DurableStoreCustody.
/// // Assert: decoded view equals the baseline view, CAIP-2 text is "eip155:8453", unsigned frame carries SIGNED_INTENT_DOMAIN_TAG, matches across distinct signatures, differs when intent_nonce advances, and commit returns DurableStoreCustody receipt.
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
/// use protocol_products::intent_and_voucher_forms::{
///     EIP712_HASH_BYTES, EvmSignedIntentView, IntentActionKind, IntentNonce,
///     IntentNonceConstructorParams, MAX_SECP256K1_SIGNATURE_BYTES, SIGNED_INTENT_DOMAIN_TAG,
///     SignedIntentConstructorParams, SignedIntentFormDescriptor, SignedIntentProduct,
///     SignedIntentReceiptParams, SignedIntentView,
/// };
/// use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
///
/// // Arrange
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 9,
/// })?;
/// let first_evm = EvmSignedIntentView {
///     chain_id: 8_453,
///     target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     action_kind: IntentActionKind::Lock,
///     intent_nonce,
///     expires_at_unix_seconds: 1_900_000_600,
///     eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
///     eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
///     call_payload: vec![0xAA, 0xBB, 0xCC, 0xDD],
///     signer_scheme: SignatureSchemeId::Secp256k1,
///     signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
/// };
/// let mut second_evm = first_evm.clone();
/// second_evm.signature_bytes = vec![0x99_u8; MAX_SECP256K1_SIGNATURE_BYTES];
/// let mut third_evm = first_evm.clone();
/// third_evm.intent_nonce = intent_nonce.checked_next()?;
/// let first_view = SignedIntentView::EvmEip712(first_evm);
/// let second_view = SignedIntentView::EvmEip712(second_evm);
/// let third_view = SignedIntentView::EvmEip712(third_evm);
///
/// // Act
/// let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
///     form_descriptor: SignedIntentFormDescriptor::EvmEip712,
///     view: first_view.clone(),
/// })?;
/// let decoded = product.decode_receipt(SignedIntentReceiptParams {
///     accepted_form: SignedIntentFormDescriptor::EvmEip712,
/// })?;
/// let caip2 = decoded.caip2_chain_id()?;
/// let first_unsigned = decoded.encode_unsigned_frame()?;
/// let second_unsigned = second_view.encode_unsigned_frame()?;
/// let third_unsigned = third_view.encode_unsigned_frame()?;
/// let receipt = product
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::DurableStoreCustody,
///     })
///     .map_err(|err| err.reason().clone())?;
///
/// // Assert
/// assert_eq!(decoded, first_view);
/// assert_eq!(caip2.as_caip2_text(), "eip155:8453");
/// assert_eq!(
///     &first_unsigned[416..416 + SIGNED_INTENT_DOMAIN_TAG.len()],
///     SIGNED_INTENT_DOMAIN_TAG
/// );
/// assert_eq!(first_unsigned, second_unsigned);
/// assert_ne!(first_unsigned, third_unsigned);
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::DurableStoreCustody);
/// # Ok::<(), protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError>(())
/// ```
pub struct SignedIntentProduct {
    pub(super) form_descriptor: SignedIntentFormDescriptor,
    pub(super) custody: SingleUseWrapper,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`IntentAndVoucherFormsError`] reason with the intact unconsumed [`SignedIntentProduct`].
pub struct SignedIntentCommitError {
    pub(super) reason: IntentAndVoucherFormsError,
    pub(super) unconsumed: Box<SignedIntentProduct>,
}

/// Two-arm consuming transition outcome returned by [`SignedIntentProduct::commit`].
pub type SignedIntentCommitReturn = Result<SingleUseCommitReceipt, SignedIntentCommitError>;

/// Form-encoder input parameters for [`ClaimVoucherProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimVoucherConstructorParams {
    /// Target claim-voucher form descriptor.
    pub form_descriptor: ClaimVoucherFormDescriptor,
    /// Typed claim-voucher view matching `form_descriptor`.
    pub view: ClaimVoucherView,
}

/// Receipt-decoder conformance parameters for [`ClaimVoucherProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVoucherReceiptParams {
    /// Expected claim-voucher form descriptor accepted by the consumer.
    pub accepted_form: ClaimVoucherFormDescriptor,
}

/// Two-arm form-encoder return type for [`ClaimVoucherProduct::try_new`].
pub type ClaimVoucherProductTryNewReturn = Result<ClaimVoucherProduct, IntentAndVoucherFormsError>;

/// Two-arm receipt-decoder return type for [`ClaimVoucherProduct::decode_receipt`].
pub type ClaimVoucherProductDecodeReceiptReturn =
    Result<ClaimVoucherView, IntentAndVoucherFormsError>;

/// Move-only single-use `CT-CLAIM-VOUCHER-V1` claim-voucher boundary product pairing [`ClaimVoucherFormDescriptor`] with a private `IntentAndVoucherEncodingVersion::V1`-prefixed canonical `EvmAbiCodec` encoding inside [`SingleUseWrapper`] custody (`PC-03@v2`, `X33@v2`, `XA-01@v3`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03@v2, X33@v2, XA-01@v3, BRANCH-CLAIM-VOUCHER-ENCODE-VALID@v2, BRANCH-CLAIM-VOUCHER-DECODE-VALID@v2, BRANCH-CLAIM-VOUCHER-UNSIGNED-PREIMAGE-VALID
/// // Contract: ClaimVoucherProduct::try_new encodes a BaseDualSigned CT-CLAIM-VOUCHER-V1 voucher, decode_receipt borrows without consuming, and encode_unsigned_voucher_preimage binds CLAIM_VOUCHER_SCHEMA_TAG and unsigned fields while excluding trailing verifier signatures.
/// // Arrange: BaseDualSignedClaimVoucherView (nonce 3), a re-signed classical_signature twin, and a nonce-advanced counterfactual (nonce 4).
/// // Act: encode ClaimVoucherProduct, decode via decode_receipt, and compute encode_unsigned_voucher_preimage across all three views.
/// // Assert: decoded view equals the input view, unsigned preimage carries CLAIM_VOUCHER_SCHEMA_TAG, remains identical across signature mutation, and changes when voucher_nonce changes.
/// use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
/// use protocol_products::intent_and_voucher_forms::{
///     BaseDualSignedClaimVoucherView, CLAIM_VOUCHER_SCHEMA_TAG, ClaimProofClassIdentifier,
///     ClaimVoucherConstructorParams, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
///     ClaimVoucherReceiptParams, ClaimVoucherView, ED25519_SIGNATURE_BYTES, VoucherNonce,
///     VoucherNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::{
///     ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     nonce: 3,
/// })?;
/// let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError::MerkleCommitment)?;
/// let base_dual = BaseDualSignedClaimVoucherView {
///     chain_id: 8_453,
///     registry_contract: [0x71_u8; EVM_PRINCIPAL_ID_BYTES],
///     voucher_nonce,
///     verifier_key_id: [0x72_u8; BYTES64_IDENTIFIER_BYTES],
///     claimant_identity: [0x73_u8; EVM_PRINCIPAL_ID_BYTES],
///     claimant_pq_commitment: [0x74_u8; BYTES64_IDENTIFIER_BYTES],
///     claimant_param_set_digest: [0x75_u8; BYTES64_IDENTIFIER_BYTES],
///     proof_class: ClaimProofClassIdentifier::Provenance,
///     claim_set_root,
///     issued_at_unix_seconds: 1_900_000_000,
///     expires_at_unix_seconds: 1_900_000_600,
///     pq_verifier_scheme: SignatureSchemeId::MlDsa87,
///     pq_verifier_key_commitment: [0x76_u8; BYTES64_IDENTIFIER_BYTES],
///     mldsa87_signature: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
///     classical_verifier_key_id: [0x78_u8; BYTES64_IDENTIFIER_BYTES],
///     classical_verifier_scheme: SignatureSchemeId::Ed25519,
///     classical_verifier_key_commitment: [0x79_u8; BYTES64_IDENTIFIER_BYTES],
///     classical_signature: vec![0x7A_u8; ED25519_SIGNATURE_BYTES],
/// };
/// let mut re_signed = base_dual.clone();
/// re_signed.classical_signature = vec![0xCC_u8; ED25519_SIGNATURE_BYTES];
/// let mut next_nonce_dual = base_dual.clone();
/// next_nonce_dual.voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     nonce: 4,
/// })?;
/// let expected_view = ClaimVoucherView::BaseDualSigned(base_dual);
/// let re_signed_view = ClaimVoucherView::BaseDualSigned(re_signed);
/// let next_nonce_view = ClaimVoucherView::BaseDualSigned(next_nonce_dual);
///
/// // Act
/// let product = ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
///     form_descriptor: ClaimVoucherFormDescriptor::BaseDualSigned,
///     view: expected_view.clone(),
/// })?;
/// let decoded = product.decode_receipt(ClaimVoucherReceiptParams {
///     accepted_form: ClaimVoucherFormDescriptor::BaseDualSigned,
/// })?;
/// let first_preimage = decoded.encode_unsigned_voucher_preimage()?;
/// let second_preimage = re_signed_view.encode_unsigned_voucher_preimage()?;
/// let next_nonce_preimage = next_nonce_view.encode_unsigned_voucher_preimage()?;
///
/// // Assert
/// assert_eq!(decoded, expected_view);
/// assert_eq!(
///     &first_preimage[576..576 + CLAIM_VOUCHER_SCHEMA_TAG.len()],
///     CLAIM_VOUCHER_SCHEMA_TAG
/// );
/// assert_eq!(first_preimage, second_preimage);
/// assert_ne!(first_preimage, next_nonce_preimage);
/// # Ok::<(), protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError>(())
/// ```
pub struct ClaimVoucherProduct {
    pub(super) form_descriptor: ClaimVoucherFormDescriptor,
    pub(super) custody: SingleUseWrapper,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`IntentAndVoucherFormsError`] reason with the intact unconsumed [`ClaimVoucherProduct`].
pub struct ClaimVoucherCommitError {
    pub(super) reason: IntentAndVoucherFormsError,
    pub(super) unconsumed: Box<ClaimVoucherProduct>,
}

/// Two-arm consuming transition outcome returned by [`ClaimVoucherProduct::commit`].
pub type ClaimVoucherCommitReturn = Result<SingleUseCommitReceipt, ClaimVoucherCommitError>;
