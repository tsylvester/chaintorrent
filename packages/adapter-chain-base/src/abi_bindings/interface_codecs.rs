//! Four-slot EVM contract and pairing-precompile codec parameter, payload, and view types for [`super`].

use chain_forms_port::declaration::{
    ChainIntentTranscriptProduct, ChainStatementTranscriptProduct,
};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES,
    SCALAR_CANONICAL_BYTES,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::CompatibilityStatementProduct;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsProduct, DeploymentId, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, ParameterSetDigest, PrincipalId,
};
use protocol_products::key_commitment::PqKeyCommitment;
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{
    BaseAbiBindingError, BaseAbiFunctionKind, BaseContractKind, BasePairingPrecompileKind,
    BaseStageOnePricingCode, EVM_FUNCTION_SELECTOR_BYTES,
};

/// Stateless collaborator slot for [`super::encode_base_contract_call`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseAbiEncodeDeps {}

/// Parameters slot for [`super::encode_base_contract_call`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseAbiEncodeParams {
    /// Target Stage-1 `Base` contract function to encode.
    pub function: BaseAbiFunctionKind,
    /// Caller-enforced calldata byte ceiling (`EVM_FUNCTION_SELECTOR_BYTES..=MAX_ABI_CALLDATA_BYTES`).
    pub max_calldata_bytes: usize,
}

/// Closed typed argument payload covering all `16` [`BaseAbiFunctionKind`] entrypoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseAbiEncodePayload {
    /// Arguments for [`BaseAbiFunctionKind::BindIdentityAccount`] (`LC-01`).
    BindIdentityAccount {
        /// `20`-byte `EvmBytes20` account principal.
        account: PrincipalId,
        /// Mandatory Day-1 `ML-DSA-87` `pq_key_commitment`.
        pq_key_commitment: PqKeyCommitment,
    },
    /// Arguments for [`BaseAbiFunctionKind::RotatePqKeyCommitment`].
    RotatePqKeyCommitment {
        /// `20`-byte `EvmBytes20` account principal.
        account: PrincipalId,
        /// Rotation-guarded `ML-DSA-87` `pq_key_commitment`.
        rotated_commitment: PqKeyCommitment,
    },
    /// Arguments for [`BaseAbiFunctionKind::ExecuteSignedIntent`].
    ExecuteSignedIntent {
        /// Validated `EvmEip712` unsigned intent transcript product.
        intent_transcript: ChainIntentTranscriptProduct,
        /// Explicit signer signature bytes (`1..=4_731`).
        signature_bytes: Vec<u8>,
    },
    /// Arguments for [`BaseAbiFunctionKind::RegisterEnvelopeKey`].
    RegisterEnvelopeKey {
        /// Validated EVM recipient PoP statement transcript product.
        pop_transcript: ChainStatementTranscriptProduct,
    },
    /// Arguments for [`BaseAbiFunctionKind::RegisterDeployment`] (`FF-04`, `LC-03`, `LI-01`, `BS20`, `S23`).
    RegisterDeployment {
        /// Non-zero `bytes64` deployment identifier.
        deployment_id: DeploymentId,
        /// `20`-byte `EvmBytes20` publisher principal (`R-14`).
        publisher: PrincipalId,
        /// Stage-1 `Base` pricing policy code (`LC-03`, `S23`).
        pricing_code: BaseStageOnePricingCode,
        /// Mandatory `LI-01` rights-holder or project content terms.
        content_terms: ContentTermsProduct,
        /// Validated piece geometry product.
        piece_geometry: PieceGeometryProduct,
        /// Authenticated `64`-byte ciphertext Merkle root.
        ciphertext_root: MerkleRoot,
        /// Mandatory non-empty `BS20` transport-independent swarm locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
        locators: Vec<SwarmLocatorProduct>,
        /// Admitted cryptographic compatibility statement product.
        compatibility_statement: CompatibilityStatementProduct,
    },
    /// Arguments for [`BaseAbiFunctionKind::ReadDeploymentView`].
    ReadDeploymentView {
        /// Non-zero `bytes64` deployment identifier to query.
        deployment_id: DeploymentId,
    },
    /// Arguments for [`BaseAbiFunctionKind::VerifyAndSettleDelivery`] (`CD-03`).
    VerifyAndSettleDelivery {
        /// Validated EVM delivery-settlement statement transcript product.
        delivery_transcript: ChainStatementTranscriptProduct,
        /// Non-empty opaque delivery proof bytes (`1..=MAX_ABI_RETURN_BYTES`).
        proof_bytes: Vec<u8>,
    },
    /// Arguments for [`BaseAbiFunctionKind::EvaluateAuthorizationBatch`] (`BS36`).
    EvaluateAuthorizationBatch {
        /// `20`-byte `EvmBytes20` holder principal.
        holder: PrincipalId,
        /// Pagination start cursor (`0`-based).
        start_cursor: u64,
        /// Bounded page size (`1..=MAX_AUTHORIZATION_BATCH_PAGE_SIZE`, `BS36`).
        page_size: u16,
    },
    /// Arguments for [`BaseAbiFunctionKind::ReadEntitlementState`] (`R10`, `LC-11`).
    ReadEntitlementState {
        /// `32`-byte `EvmUint256` entitlement token identifier.
        entitlement_id: EntitlementId,
        /// Explicit guard refusing direct transfer/approval attempts without a delivery envelope (`LC-11`).
        direct_transfer_requested: bool,
    },
    /// Arguments for [`BaseAbiFunctionKind::CreateOrWithdrawLock`].
    CreateOrWithdrawLock {
        /// `20`-byte `EvmBytes20` locker principal.
        locker: PrincipalId,
        /// `32`-byte `EvmUint256` entitlement token identifier.
        entitlement_id: EntitlementId,
        /// `true` to create a lock, `false` to withdraw.
        is_create: bool,
        /// Explicit guard refusing direct transfer/approval attempts (`LC-11`).
        direct_transfer_requested: bool,
    },
    /// Arguments for [`BaseAbiFunctionKind::RegisterEscrowDeployment`].
    RegisterEscrowDeployment {
        /// Non-zero `bytes64` deployment identifier.
        deployment_id: DeploymentId,
        /// Mandatory `LI-01` content terms for escrowed record.
        content_terms: ContentTermsProduct,
        /// Mandatory non-empty `BS20` swarm locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
        locators: Vec<SwarmLocatorProduct>,
    },
    /// Arguments for [`BaseAbiFunctionKind::RedeemClaimVoucher`].
    RedeemClaimVoucher {
        /// Non-zero `bytes64` deployment identifier.
        deployment_id: DeploymentId,
        /// `20`-byte `EvmBytes20` claimant principal.
        claimant: PrincipalId,
        /// Non-empty claim voucher bytes (`1..=65_536`).
        voucher_bytes: Vec<u8>,
    },
    /// Arguments for [`BaseAbiFunctionKind::ReadVerifierKeyState`].
    ReadVerifierKeyState {
        /// Non-zero `bytes64` parameter-set digest.
        parameter_set_digest: ParameterSetDigest,
    },
    /// Arguments for [`BaseAbiFunctionKind::VerifyP256Attestation`] (`LC08`).
    VerifyP256Attestation {
        /// Canonical `RIP-7212` `P-256` attestation input tuple.
        attestation: Rip7212P256AttestationInput,
    },
    /// Arguments for [`BaseAbiFunctionKind::ResolveAdapterBinding`] (`R-14`).
    ResolveAdapterBinding {
        /// `20`-byte `EvmBytes20` `AdapterRegistry` contract principal.
        adapter_registry: PrincipalId,
        /// Non-zero `bytes64` deployment identifier.
        deployment_id: DeploymentId,
    },
    /// Arguments for [`BaseAbiFunctionKind::ReadParameterSetStatus`].
    ReadParameterSetStatus {
        /// Non-zero `bytes64` parameter-set digest.
        parameter_set_digest: ParameterSetDigest,
    },
}

/// Encoded Stage-1 `Base` EVM contract call carrying selector prefix and canonical `32`-byte ABI calldata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedBaseContractCall {
    /// Target private Solidity counterpart contract.
    pub contract: BaseContractKind,
    /// Target Stage-1 `Base` ABI function.
    pub function: BaseAbiFunctionKind,
    /// Leading `4`-byte `keccak256` Solidity function selector.
    pub selector: [u8; EVM_FUNCTION_SELECTOR_BYTES],
    /// Complete calldata (`selector || canonical_abi_args`).
    pub calldata: Vec<u8>,
}

/// Two-arm return type of [`super::encode_base_contract_call`].
pub type BaseAbiEncodeReturn = Result<EncodedBaseContractCall, BaseAbiBindingError>;

/// Four-slot standalone function type for [`super::encode_base_contract_call`].
pub type EncodeBaseContractCallFn =
    fn(&BaseAbiEncodeDeps, BaseAbiEncodeParams, BaseAbiEncodePayload) -> BaseAbiEncodeReturn;

/// Stateless collaborator slot for [`super::decode_base_contract_return`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseAbiDecodeDeps {}

/// Parameters slot for [`super::decode_base_contract_return`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseAbiDecodeParams {
    /// Expected Stage-1 `Base` contract function whose return tuple is decoded.
    pub function: BaseAbiFunctionKind,
    /// Pre-parse return-data byte ceiling (`EVM_ABI_WORD_BYTES..=MAX_ABI_RETURN_BYTES`, `XA-01@v2`).
    pub max_return_bytes: usize,
}

/// Untrusted return payload slot for [`super::decode_base_contract_return`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseAbiDecodePayload {
    /// Untrusted raw `eth_call` return bytes.
    pub raw_return_bytes: Vec<u8>,
}

/// Decoded Stage-1 `Base` deployment view (`FF-04`, `LC-03`, `LI-01`, `S23`, `BS20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseDeploymentView {
    /// State-locked `FF-04` `DeploymentId`.
    pub deployment_id: DeploymentId,
    /// Stage-1 `Base` pricing policy code (`LC-03`, `S23`).
    pub pricing_code: BaseStageOnePricingCode,
    /// Mandatory `LI-01` content terms product.
    pub content_terms: ContentTermsProduct,
    /// Validated piece geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Authenticated `64`-byte ciphertext Merkle root.
    pub ciphertext_root: MerkleRoot,
    /// Non-empty `BS20` swarm locator list (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
    pub locators: Vec<SwarmLocatorProduct>,
    /// Admitted cryptographic compatibility statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
}

/// Single entry inside a `BS36` zero-gas paginated authorization batch response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseAuthorizationBatchItem {
    /// `32`-byte `EvmUint256` entitlement token identifier.
    pub entitlement_id: EntitlementId,
    /// Whether the queried holder is currently authorized for `entitlement_id`.
    pub authorized: bool,
}

/// Decoded `BS36` zero-gas paginated authorization batch page (`1..=MAX_AUTHORIZATION_BATCH_PAGE_SIZE` or empty terminal page).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseAuthorizationBatchPage {
    /// Bounded page items (`items.len() <= MAX_AUTHORIZATION_BATCH_PAGE_SIZE`).
    pub items: Vec<BaseAuthorizationBatchItem>,
    /// Next pagination cursor (`None` when terminal page).
    pub next_cursor: Option<u64>,
}

/// Decoded `R10` / `LC-11` ERC-721 entitlement state view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseEntitlementStateView {
    /// `32`-byte `EvmUint256` entitlement token identifier.
    pub entitlement_id: EntitlementId,
    /// `20`-byte `EvmBytes20` current holder principal.
    pub holder: PrincipalId,
    /// `R10` dynamic unbounded supply `uint256` counter (big-endian `32` bytes).
    pub total_minted_supply_be: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    /// Confirmed `LC-11` invariant: direct transfers/approvals are disabled (`true`).
    pub direct_transfer_disabled: bool,
    /// Confirmed `LC-11` invariant: delivery envelope was recorded on-chain (`true`).
    pub envelope_recorded: bool,
}

/// Decoded `CD-03` verifiable-delivery settlement receipt view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseDeliverySettlementReceiptView {
    /// Settled `32`-byte `EvmUint256` entitlement token identifier.
    pub entitlement_id: EntitlementId,
    /// `20`-byte `EvmBytes20` recipient principal.
    pub recipient: PrincipalId,
    /// Non-zero settlement block number.
    pub settled_block_number: u64,
    /// Confirmed settlement verdict.
    pub settled: bool,
}

/// Decoded `LC-01` Day-1 `bytes64` `pq_key_commitment` identity binding view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseIdentityBindingView {
    /// `20`-byte `EvmBytes20` bound account principal.
    pub account: PrincipalId,
    /// Non-zero Day-1 `bytes64` `pq_key_commitment` (`LC-01`).
    pub pq_key_commitment_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Decoded `R-14` `AdapterRegistry` binding view (`20`-byte `EvmBytes20` `PrincipalId`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseAdapterBindingView {
    /// `20`-byte `EvmBytes20` resolved adapter contract principal (`R-14`).
    pub adapter_principal: PrincipalId,
    /// Whether the binding is currently active.
    pub active: bool,
}

/// Decoded `LC08` `RIP-7212` `P-256` attestation verification result view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseP256AttestationResultView {
    /// Canonical `P-256` attestation verification verdict (`LC08`).
    pub valid: bool,
}

/// Decoded verifier-key status view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseVerifierKeyStatusView {
    /// Non-zero `bytes64` parameter-set digest.
    pub parameter_set_digest: ParameterSetDigest,
    /// Whether the verifier key is active on-chain.
    pub active: bool,
}

/// Decoded parameter-set status view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseParameterSetStatusView {
    /// Non-zero `bytes64` parameter-set digest.
    pub parameter_set_digest: ParameterSetDigest,
    /// Whether the parameter set is live.
    pub live: bool,
    /// Monotonic on-chain revision counter.
    pub revision: u64,
}

/// Decoded boolean acknowledgment view for mutating contract entrypoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseBooleanAckView {
    /// Canonical boolean acknowledgment returned by the contract.
    pub accepted: bool,
}

/// Closed typed return view produced by [`super::decode_base_contract_return`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedBaseContractReturn {
    /// Decoded `ReadDeploymentView` tuple (`FF-04`, `LC-03`, `LI-01`, `S23`, `BS20`).
    DeploymentView(BaseDeploymentView),
    /// Decoded `EvaluateAuthorizationBatch` paginated tuple (`BS36`).
    AuthorizationBatchPage(BaseAuthorizationBatchPage),
    /// Decoded `ReadEntitlementState` tuple (`R10`, `LC-11`).
    EntitlementStateView(BaseEntitlementStateView),
    /// Decoded `VerifyAndSettleDelivery` receipt tuple (`CD-03`).
    DeliverySettlementReceiptView(BaseDeliverySettlementReceiptView),
    /// Decoded `BindIdentityAccount` / `RotatePqKeyCommitment` binding tuple (`LC-01`).
    IdentityBindingView(BaseIdentityBindingView),
    /// Decoded `ResolveAdapterBinding` tuple (`R-14`).
    AdapterBindingView(BaseAdapterBindingView),
    /// Decoded `VerifyP256Attestation` tuple (`LC08`).
    P256AttestationResultView(BaseP256AttestationResultView),
    /// Decoded `ReadVerifierKeyState` tuple.
    VerifierKeyStatusView(BaseVerifierKeyStatusView),
    /// Decoded `ReadParameterSetStatus` tuple.
    ParameterSetStatusView(BaseParameterSetStatusView),
    /// Decoded boolean acknowledgment tuple.
    BooleanAckView(BaseBooleanAckView),
}

/// Two-arm return type of [`super::decode_base_contract_return`].
pub type BaseAbiDecodeReturn = Result<DecodedBaseContractReturn, BaseAbiBindingError>;

/// Four-slot standalone function type for [`super::decode_base_contract_return`].
pub type DecodeBaseContractReturnFn =
    fn(&BaseAbiDecodeDeps, BaseAbiDecodeParams, BaseAbiDecodePayload) -> BaseAbiDecodeReturn;

/// Stateless collaborator slot for [`super::encode_base_precompile_call`] and [`super::decode_base_precompile_return`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasePrecompileCodecDeps {}

/// Parameters slot for [`super::encode_base_precompile_call`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasePrecompileEncodeParams {
    /// Target pairing or `RIP-7212` `P-256` EVM precompile.
    pub kind: BasePairingPrecompileKind,
}

/// Single `(G1, scalar)` term for `EIP-2537` `BLS12-381` `G1` MSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bls12G1MsmTerm {
    /// `128`-byte `EIP-2537` `BLS12-381` `G1` point.
    pub point: [u8; BLS12_381_G1_EVM_BYTES],
    /// `32`-byte big-endian canonical `Fr` scalar.
    pub scalar: [u8; SCALAR_CANONICAL_BYTES],
}

/// Single `(G2, scalar)` term for `EIP-2537` `BLS12-381` `G2` MSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bls12G2MsmTerm {
    /// `256`-byte `EIP-2537` `BLS12-381` `G2` point.
    pub point: [u8; BLS12_381_G2_EVM_BYTES],
    /// `32`-byte big-endian canonical `Fr` scalar.
    pub scalar: [u8; SCALAR_CANONICAL_BYTES],
}

/// Single `(G1, G2)` pair for `EIP-2537` `BLS12-381` pairing check (`384` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bls12PairingPair {
    /// `128`-byte `EIP-2537` `BLS12-381` `G1` point.
    pub g1: [u8; BLS12_381_G1_EVM_BYTES],
    /// `256`-byte `EIP-2537` `BLS12-381` `G2` point.
    pub g2: [u8; BLS12_381_G2_EVM_BYTES],
}

/// Single `(G1, G2)` pair for `EIP-197` `BN254` pairing check (`192` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bn254PairingPair {
    /// `64`-byte `EIP-196` `BN254` `G1` point.
    pub g1: [u8; BN254_G1_EVM_BYTES],
    /// `128`-byte `EIP-197` `BN254` `G2` point.
    pub g2: [u8; BN254_G2_EVM_BYTES],
}

/// `160`-byte `RIP-7212` `P-256` attestation input tuple (`hash || r || s || x || y`, `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rip7212P256AttestationInput {
    /// `32`-byte message digest (`!= 0`).
    pub message_hash: [u8; SCALAR_CANONICAL_BYTES],
    /// `32`-byte big-endian ECDSA `r` (`1 <= r < n`).
    pub r: [u8; SCALAR_CANONICAL_BYTES],
    /// `32`-byte big-endian ECDSA `s` (`1 <= s < n`).
    pub s: [u8; SCALAR_CANONICAL_BYTES],
    /// `32`-byte big-endian `P-256` public-key `x` (`1 <= x < p`).
    pub public_key_x: [u8; SCALAR_CANONICAL_BYTES],
    /// `32`-byte big-endian `P-256` public-key `y` (`1 <= y < p`).
    pub public_key_y: [u8; SCALAR_CANONICAL_BYTES],
}

/// Closed typed operand payload covering all `9` [`BasePairingPrecompileKind`] precompiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BasePrecompileEncodePayload {
    /// `EIP-2537` `BLS12-381` `G1` addition operands.
    Bls12G1Add {
        /// Left `128`-byte `G1` point.
        lhs: [u8; BLS12_381_G1_EVM_BYTES],
        /// Right `128`-byte `G1` point.
        rhs: [u8; BLS12_381_G1_EVM_BYTES],
    },
    /// `EIP-2537` `BLS12-381` `G1` MSM terms (`1..=MAX_PAIRING_PRODUCT_PAIRS`).
    Bls12G1Msm {
        /// Bounded `(G1, scalar)` terms.
        terms: Vec<Bls12G1MsmTerm>,
    },
    /// `EIP-2537` `BLS12-381` `G2` addition operands (boxed to bound enum stack delta).
    Bls12G2Add {
        /// Left `256`-byte `G2` point.
        lhs: Box<[u8; BLS12_381_G2_EVM_BYTES]>,
        /// Right `256`-byte `G2` point.
        rhs: Box<[u8; BLS12_381_G2_EVM_BYTES]>,
    },
    /// `EIP-2537` `BLS12-381` `G2` MSM terms (`1..=MAX_PAIRING_PRODUCT_PAIRS`).
    Bls12G2Msm {
        /// Bounded `(G2, scalar)` terms.
        terms: Vec<Bls12G2MsmTerm>,
    },
    /// `EIP-2537` `BLS12-381` pairing-check pairs (`1..=MAX_PAIRING_PRODUCT_PAIRS`).
    Bls12PairingCheck {
        /// Bounded `(G1, G2)` pairs.
        pairs: Vec<Bls12PairingPair>,
    },
    /// `EIP-196` `BN254` `G1` addition operands.
    Bn254G1Add {
        /// Left `64`-byte `G1` point.
        lhs: [u8; BN254_G1_EVM_BYTES],
        /// Right `64`-byte `G1` point.
        rhs: [u8; BN254_G1_EVM_BYTES],
    },
    /// `EIP-196` `BN254` `G1` scalar multiplication operands.
    Bn254G1Mul {
        /// `64`-byte `G1` point.
        point: [u8; BN254_G1_EVM_BYTES],
        /// `32`-byte big-endian canonical `BN254` `Fr` scalar.
        scalar: [u8; SCALAR_CANONICAL_BYTES],
    },
    /// `EIP-197` `BN254` pairing-check pairs (`1..=MAX_PAIRING_PRODUCT_PAIRS`).
    Bn254PairingCheck {
        /// Bounded `(G1, G2)` pairs.
        pairs: Vec<Bn254PairingPair>,
    },
    /// `RIP-7212` `P-256` attestation verification input (`LC08`).
    Rip7212P256Verify(Rip7212P256AttestationInput),
}

/// Encoded Stage-1 `Base` precompile wire call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedBasePrecompileCall {
    /// Target precompile kind.
    pub kind: BasePairingPrecompileKind,
    /// Canonical `20`-byte EVM precompile address.
    pub precompile_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Validated precompile wire input bytes.
    pub input_bytes: Vec<u8>,
}

/// Two-arm return type of [`super::encode_base_precompile_call`].
pub type BasePrecompileEncodeReturn = Result<EncodedBasePrecompileCall, BaseAbiBindingError>;

/// Four-slot standalone function type for [`super::encode_base_precompile_call`].
pub type EncodeBasePrecompileCallFn = fn(
    &BasePrecompileCodecDeps,
    BasePrecompileEncodeParams,
    BasePrecompileEncodePayload,
) -> BasePrecompileEncodeReturn;

/// Parameters slot for [`super::decode_base_precompile_return`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasePrecompileDecodeParams {
    /// Expected precompile kind whose output is decoded.
    pub kind: BasePairingPrecompileKind,
}

/// Untrusted output payload slot for [`super::decode_base_precompile_return`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasePrecompileDecodePayload {
    /// Untrusted raw EVM precompile return bytes.
    pub raw_output_bytes: Vec<u8>,
}

/// Closed typed return view produced by [`super::decode_base_precompile_return`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedBasePrecompileReturn {
    /// Validated prime-subgroup `128`-byte `EIP-2537` `BLS12-381` `G1` point.
    Bls12G1Point([u8; BLS12_381_G1_EVM_BYTES]),
    /// Validated prime-subgroup `256`-byte `EIP-2537` `BLS12-381` `G2` point.
    Bls12G2Point([u8; BLS12_381_G2_EVM_BYTES]),
    /// Validated prime-subgroup `64`-byte `EIP-196` `BN254` `G1` point.
    Bn254G1Point([u8; BN254_G1_EVM_BYTES]),
    /// Canonical boolean pairing-check verdict (`EIP-2537` or `EIP-197`).
    PairingCheckValid(bool),
    /// Canonical boolean `RIP-7212` `P-256` attestation verdict (`LC08`).
    Rip7212AttestationValid(bool),
}

/// Two-arm return type of [`super::decode_base_precompile_return`].
pub type BasePrecompileDecodeReturn = Result<DecodedBasePrecompileReturn, BaseAbiBindingError>;

/// Four-slot standalone function type for [`super::decode_base_precompile_return`].
pub type DecodeBasePrecompileReturnFn = fn(
    &BasePrecompileCodecDeps,
    BasePrecompileDecodeParams,
    BasePrecompileDecodePayload,
) -> BasePrecompileDecodeReturn;

/// Persisted fuzz regression fixture replayed by unit tests and `fuzz/fuzz_targets/abi_bindings.rs` (`XA-01@v2`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseAbiFuzzRegressionCase {
    /// Target contract function for contract-return replay.
    pub function: BaseAbiFunctionKind,
    /// Optional precompile kind for precompile-output replay.
    pub precompile: Option<BasePairingPrecompileKind>,
    /// Persisted raw untrusted wire input expected to fail closed.
    pub raw_input: Vec<u8>,
}

/// Named `proptest` strategy alias producing valid encoded contract return bytes (`(function, raw_return_bytes)`).
#[cfg(any(test, feature = "test-support"))]
pub type ValidBaseContractReturnBytesStrategy = BoxedStrategy<(BaseAbiFunctionKind, Vec<u8>)>;

/// Named `proptest` strategy alias producing valid encoded precompile output bytes (`(kind, raw_output_bytes)`).
#[cfg(any(test, feature = "test-support"))]
pub type ValidBasePrecompileOutputBytesStrategy =
    BoxedStrategy<(BasePairingPrecompileKind, Vec<u8>)>;

/// Named `proptest` strategy alias producing shrinking malformed contract return bytes (`(function, raw_return_bytes)`).
#[cfg(any(test, feature = "test-support"))]
pub type MalformedBaseContractReturnBytesStrategy = BoxedStrategy<(BaseAbiFunctionKind, Vec<u8>)>;

/// Named `proptest` strategy alias producing shrinking malformed precompile output bytes (`(kind, raw_output_bytes)`).
#[cfg(any(test, feature = "test-support"))]
pub type MalformedBasePrecompileOutputBytesStrategy =
    BoxedStrategy<(BasePairingPrecompileKind, Vec<u8>)>;
