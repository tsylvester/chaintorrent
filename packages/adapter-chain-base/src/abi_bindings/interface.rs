//! Owned constants, closed-set identifiers, and error surface for [`super`].

use canonical_codec::field_frame::CanonicalCodecError;
use chain_forms_port::declaration::{ChainFormsDeclarationError, MAX_INTENT_TRANSCRIPT_WIRE_BYTES};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES,
    PairingCapabilityError,
};
use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;

/// Leading `4`-byte `keccak256` Solidity function selector prefix ahead of `32`-byte ABI arguments.
pub const EVM_FUNCTION_SELECTOR_BYTES: usize = 4;

/// Maximum encoded EVM contract calldata byte length (`EVM_FUNCTION_SELECTOR_BYTES + MAX_INTENT_TRANSCRIPT_WIRE_BYTES`, `1_573_508`, `XA-01@v2`).
pub const MAX_ABI_CALLDATA_BYTES: usize =
    EVM_FUNCTION_SELECTOR_BYTES.saturating_add(MAX_INTENT_TRANSCRIPT_WIRE_BYTES);

/// Pre-parse ceiling on untrusted `eth_call` return payloads (`524_288`, `512 KiB`, `XA-01@v2`).
pub const MAX_ABI_RETURN_BYTES: usize = 524_288;

/// Maximum zero-gas paginated `evaluate_authorization_batch` query page size (`128`, `BS36`).
pub const MAX_AUTHORIZATION_BATCH_PAGE_SIZE: usize = 128;

/// `EIP-2537` `BLS12-381` pairing-check input pair byte width (`128`-byte `G1` plus `256`-byte `G2`, `384`, `CR-09@v4`).
pub const EIP2537_BLS12_PAIRING_PAIR_BYTES: usize =
    BLS12_381_G1_EVM_BYTES.saturating_add(BLS12_381_G2_EVM_BYTES);

/// `EIP-197` `BN254` pairing-check input pair byte width (`64`-byte `G1` plus `128`-byte `G2`, `192`, `CR-09@v4`).
pub const EIP197_BN254_PAIRING_PAIR_BYTES: usize =
    BN254_G1_EVM_BYTES.saturating_add(BN254_G2_EVM_BYTES);

/// Canonical `32`-byte boolean output word width of EVM pairing-check precompiles (`32`, `CR-09@v4`).
pub const EVM_PAIRING_CHECK_OUTPUT_BYTES: usize = 32;

/// Canonical `RIP-7212` `P-256` attestation precompile address (`0x0000000000000000000000000000000000000100`, `LC08`).
pub const RIP7212_P256_PRECOMPILE_ADDRESS: [u8; EVM_PRINCIPAL_ID_BYTES] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00,
];

/// Exact `RIP-7212` `P-256` precompile input byte width (`5 * 32`-byte `hash || r || s || x || y`, `160`, `LC08`).
pub const RIP7212_P256_INPUT_BYTES: usize = 160;

/// Canonical `32`-byte `RIP-7212` `P-256` precompile output word width (`32`, `LC08`).
pub const RIP7212_P256_OUTPUT_BYTES: usize = 32;

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseAbiDomain {
    /// Domain of [`BaseAbiDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`BaseContractKind`] (`"contract"`, wire code `2_u8`).
    Contract,
    /// Domain of [`BaseAbiFunctionKind`] (`"function"`, wire code `3_u8`).
    Function,
    /// Domain of [`BaseStageOnePricingCode`] (`"pricing_policy"`, wire code `4_u8`).
    PricingPolicy,
    /// Domain of [`BasePairingPrecompileKind`] (`"precompile"`, wire code `5_u8`).
    Precompile,
    /// Domain of [`BaseAbiProductErrorKind`] (`"product_error"`, wire code `6_u8`).
    ProductError,
}

/// Two-arm boundary admission return type for [`BaseAbiDomain`].
pub type BaseAbiDomainAdmissionReturn = Result<BaseAbiDomain, BaseAbiBindingError>;

/// Closed identifier enumerating every private `contracts/evm` Solidity counterpart (`1_u8..=14_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseContractKind {
    /// `ParameterSets` contract (`"parameter_sets"`, wire code `1_u8`).
    ParameterSets,
    /// `PairingLib` contract (`"pairing_lib"`, wire code `2_u8`).
    PairingLib,
    /// `DeliveryVerifier` contract (`"delivery_verifier"`, wire code `3_u8`).
    DeliveryVerifier,
    /// `IdentityAccount` contract (`"identity_account"`, wire code `4_u8`).
    IdentityAccount,
    /// `Binding` contract (`"binding"`, wire code `5_u8`).
    Binding,
    /// `Registry` contract (`"registry"`, wire code `6_u8`).
    Registry,
    /// `Erc721Entitlement` contract (`"erc721_entitlement"`, wire code `7_u8`).
    Erc721Entitlement,
    /// `EnvelopeKeys` contract (`"envelope_keys"`, wire code `8_u8`).
    EnvelopeKeys,
    /// `Locks` contract (`"locks"`, wire code `9_u8`).
    Locks,
    /// `Escrow` contract (`"escrow"`, wire code `10_u8`).
    Escrow,
    /// `Claims` contract (`"claims"`, wire code `11_u8`).
    Claims,
    /// `VerifierKeys` contract (`"verifier_keys"`, wire code `12_u8`).
    VerifierKeys,
    /// `P256AttestationVerifier` contract (`"p256_attestation_verifier"`, wire code `13_u8`).
    P256AttestationVerifier,
    /// `AdapterRegistry` contract (`"adapter_registry"`, wire code `14_u8`).
    AdapterRegistry,
}

/// Two-arm boundary admission return type for [`BaseContractKind`].
pub type BaseContractKindAdmissionReturn = Result<BaseContractKind, BaseAbiBindingError>;

/// Closed identifier enumerating every Stage-1 `Base` EVM contract ABI entrypoint (`1_u8..=16_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseAbiFunctionKind {
    /// Bind identity account (`"bind_identity_account"`, wire code `1_u8`).
    BindIdentityAccount,
    /// Rotate `ML-DSA-87` `pq_key_commitment` (`"rotate_pq_key_commitment"`, wire code `2_u8`).
    RotatePqKeyCommitment,
    /// Execute signed intent (`"execute_signed_intent"`, wire code `3_u8`).
    ExecuteSignedIntent,
    /// Register recipient envelope key (`"register_envelope_key"`, wire code `4_u8`).
    RegisterEnvelopeKey,
    /// Register deployment (`"register_deployment"`, wire code `5_u8`).
    RegisterDeployment,
    /// Read deployment view (`"read_deployment_view"`, wire code `6_u8`).
    ReadDeploymentView,
    /// Verify and settle verifiable delivery (`"verify_and_settle_delivery"`, wire code `7_u8`).
    VerifyAndSettleDelivery,
    /// Evaluate zero-gas paginated authorization batch (`"evaluate_authorization_batch"`, wire code `8_u8`, `BS36`).
    EvaluateAuthorizationBatch,
    /// Read entitlement state (`"read_entitlement_state"`, wire code `9_u8`, `R10`, `LC-11`).
    ReadEntitlementState,
    /// Create or withdraw lock (`"create_or_withdraw_lock"`, wire code `10_u8`).
    CreateOrWithdrawLock,
    /// Register First Finder escrow deployment (`"register_escrow_deployment"`, wire code `11_u8`).
    RegisterEscrowDeployment,
    /// Redeem claim voucher (`"redeem_claim_voucher"`, wire code `12_u8`).
    RedeemClaimVoucher,
    /// Read verifier key state (`"read_verifier_key_state"`, wire code `13_u8`).
    ReadVerifierKeyState,
    /// Verify `RIP-7212` `P-256` attestation (`"verify_p256_attestation"`, wire code `14_u8`, `LC08`).
    VerifyP256Attestation,
    /// Resolve `R-14` `AdapterRegistry` binding (`"resolve_adapter_binding"`, wire code `15_u8`, `R-14`).
    ResolveAdapterBinding,
    /// Read parameter set status (`"read_parameter_set_status"`, wire code `16_u8`).
    ReadParameterSetStatus,
}

/// Two-arm boundary admission return type for [`BaseAbiFunctionKind`].
pub type BaseAbiFunctionKindAdmissionReturn = Result<BaseAbiFunctionKind, BaseAbiBindingError>;

/// Closed Stage-1 `Base` pricing-policy wire code omitting confidential third-party paid catalogs by construction (`LC-03`, `S23`, `1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseStageOnePricingCode {
    /// `$0.00` public-plaintext catalog policy (`"public_plaintext_zero_price"`, wire code `1_u8`).
    PlaintextZeroPrice,
    /// Public open-source dogfood flow-proof policy (`"public_dogfood_flow_proof"`, wire code `2_u8`).
    DogfoodFlowProof,
}

/// Two-arm boundary admission return type for [`BaseStageOnePricingCode`].
pub type BaseStageOnePricingCodeAdmissionReturn =
    Result<BaseStageOnePricingCode, BaseAbiBindingError>;

/// Closed identifier for Stage-1 `Base` pairing and `RIP-7212` `P-256` EVM precompiles (`1_u8..=9_u8`, `CR-09@v4`, `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BasePairingPrecompileKind {
    /// `EIP-2537` `BLS12-381` `G1` addition (`"eip2537_bls12_g1_add"`, wire code `1_u8`).
    Eip2537Bls12G1Add,
    /// `EIP-2537` `BLS12-381` `G1` multi-scalar multiplication (`"eip2537_bls12_g1_msm"`, wire code `2_u8`).
    Eip2537Bls12G1Msm,
    /// `EIP-2537` `BLS12-381` `G2` addition (`"eip2537_bls12_g2_add"`, wire code `3_u8`).
    Eip2537Bls12G2Add,
    /// `EIP-2537` `BLS12-381` `G2` multi-scalar multiplication (`"eip2537_bls12_g2_msm"`, wire code `4_u8`).
    Eip2537Bls12G2Msm,
    /// `EIP-2537` `BLS12-381` pairing product check (`"eip2537_bls12_pairing_check"`, wire code `5_u8`).
    Eip2537Bls12PairingCheck,
    /// `EIP-196` `BN254` `G1` addition (`"eip196_bn254_g1_add"`, wire code `6_u8`).
    Eip196Bn254G1Add,
    /// `EIP-196` `BN254` `G1` scalar multiplication (`"eip196_bn254_g1_mul"`, wire code `7_u8`).
    Eip196Bn254G1Mul,
    /// `EIP-197` `BN254` pairing product check (`"eip197_bn254_pairing_check"`, wire code `8_u8`).
    Eip197Bn254PairingCheck,
    /// `RIP-7212` `P-256` attestation verification (`"rip7212_p256_verify"`, wire code `9_u8`, `LC08`).
    Rip7212P256Verify,
}

/// Two-arm boundary admission return type for [`BasePairingPrecompileKind`].
pub type BasePairingPrecompileKindAdmissionReturn =
    Result<BasePairingPrecompileKind, BaseAbiBindingError>;

/// Closed identifier classifying upstream `protocol-products` receipt refusals inside [`BaseAbiBindingError`] (`1_u8..=10_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseAbiProductErrorKind {
    /// `protocol_products::deployment_identity` refusal (`"deployment_identity"`, wire code `1_u8`).
    DeploymentIdentity,
    /// `protocol_products::piece_geometry` refusal (`"piece_geometry"`, wire code `2_u8`).
    PieceGeometry,
    /// `protocol_products::merkle_commitment` refusal (`"merkle_commitment"`, wire code `3_u8`).
    MerkleCommitment,
    /// `protocol_products::key_commitment` refusal (`"key_commitment"`, wire code `4_u8`).
    KeyCommitment,
    /// `protocol_products::swarm_locators` refusal (`"swarm_locators"`, wire code `5_u8`).
    SwarmLocators,
    /// `protocol_products::credential_forms` refusal (`"credential_forms"`, wire code `6_u8`).
    CredentialForms,
    /// `protocol_products::envelope_and_pop_forms` refusal (`"envelope_forms"`, wire code `7_u8`).
    EnvelopeForms,
    /// `protocol_products::delivery_statements` refusal (`"delivery_statements"`, wire code `8_u8`).
    DeliveryStatements,
    /// `protocol_products::intent_and_voucher_forms` refusal (`"intent_and_voucher"`, wire code `9_u8`).
    IntentAndVoucher,
    /// `protocol_products::compatibility_suite` refusal (`"compatibility_suite"`, wire code `10_u8`).
    CompatibilitySuite,
}

/// Two-arm boundary admission return type for [`BaseAbiProductErrorKind`].
pub type BaseAbiProductErrorKindAdmissionReturn =
    Result<BaseAbiProductErrorKind, BaseAbiBindingError>;

/// Secret-free uniquely owned EVM ABI and pairing-precompile codec error mapping 1-to-1 onto [`crate::error::BaseAbiDecodeReason`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseAbiBindingError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain that refused the candidate spelling.
        domain: BaseAbiDomain,
    },
    /// Boundary wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnknownWireCode {
        /// Closed domain that refused `wire_code`.
        domain: BaseAbiDomain,
        /// Reserved `0_u8` or unrecognized wire code.
        wire_code: u8,
    },
    /// Caller-supplied calldata or return byte ceiling lay outside the permitted range.
    InvalidCeilingParam {
        /// Rejected ceiling parameter.
        actual: usize,
        /// Inclusive upper bound permitted for that ceiling.
        max_allowed: usize,
    },
    /// Encoded calldata or raw return payload exceeded its configured ceiling (`XA-01@v2`).
    PayloadExceedsCeiling {
        /// Actual byte length observed.
        actual_bytes: usize,
        /// Maximum permitted byte length.
        max_bytes: usize,
    },
    /// Raw return payload was empty, misaligned to `32`-byte words, or truncated (`XA-01@v2`).
    TruncatedOrMisalignedPayload {
        /// Minimum byte length required.
        needed_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Function selector or payload variant disagreed with `expected_function`.
    SelectorOrVariantMismatch {
        /// Expected [`BaseAbiFunctionKind`].
        expected_function: BaseAbiFunctionKind,
        /// Byte length of the offending payload (`0` on pre-encode variant mismatch).
        payload_byte_length: usize,
    },
    /// Direct ERC-721 entitlement transfer or approval without recorded delivery envelope is disabled (`LC-11`).
    DirectEntitlementTransferDisabled {
        /// Byte length of the offending payload (`0` on pre-encode refusal).
        payload_byte_length: usize,
    },
    /// Decoded Stage-1 `Base` pricing policy lay outside [`BaseStageOnePricingCode::ALL`] (`LC-03`, `S23`).
    DisallowedStageOnePricingPolicy {
        /// Unrecognized or disallowed raw pricing wire code.
        raw_code: u8,
        /// Byte length of the offending return payload.
        payload_byte_length: usize,
    },
    /// Pagination page size, precompile batch arity, or decoded word lay outside permitted bounds (`BS36`, `XA-01@v2`).
    OutOfRangePaginationOrWord {
        /// Out-of-range value observed.
        actual_value: u64,
        /// Maximum permitted value.
        max_allowed: u64,
        /// Byte length of the offending payload.
        payload_byte_length: usize,
    },
    /// Mandatory `LI-01` `ContentTermsProduct` or `BS20` `SwarmLocatorProduct` binding was missing or exceeded bounds (`LI-01`, `BS20`).
    MissingMandatoryContentTermsOrLocator {
        /// Byte length of the offending payload.
        payload_byte_length: usize,
    },
    /// Canonical `32`-byte word `EvmAbiCodec` encoding or decoding failed (`XA-01@v2`, `CR-09@v4`).
    CanonicalCodec {
        /// Byte length of the offending payload.
        payload_byte_length: usize,
        /// Underlying [`CanonicalCodecError`] surfaced via `std::error::Error::source`.
        source: CanonicalCodecError,
    },
    /// Pairing-precompile algebraic operand or output subgroup validation failed (`CR-09@v4`, `XA-01@v2`).
    PairingPrecompile {
        /// Precompile that rejected the algebraic input or output.
        kind: BasePairingPrecompileKind,
        /// Byte length of the offending precompile buffer.
        payload_byte_length: usize,
        /// Underlying [`PairingCapabilityError`] surfaced via `std::error::Error::source`.
        source: PairingCapabilityError,
    },
    /// Precompile return payload had invalid length or non-canonical `32`-byte boolean word (`CR-09@v4`, `LC08`).
    PairingPrecompileOutputInvalid {
        /// Precompile whose output failed width or boolean checks.
        kind: BasePairingPrecompileKind,
        /// Actual output byte length supplied.
        actual_bytes: usize,
    },
    /// `RIP-7212` `P-256` attestation input carried zero or out-of-range curve/scalar operands (`LC08`).
    Rip7212AttestationInputInvalid {
        /// Byte length of the `RIP-7212` input (`RIP7212_P256_INPUT_BYTES`).
        payload_byte_length: usize,
    },
    /// Embedded `chain-forms-port` statement or intent transcript failed receipt validation.
    ChainFormsDeclaration {
        /// Byte length of the offending payload.
        payload_byte_length: usize,
        /// Underlying [`ChainFormsDeclarationError`] surfaced via `std::error::Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// Upstream `protocol-products` construction or receipt validation failed.
    ProductReceipt {
        /// Byte length of the offending payload.
        payload_byte_length: usize,
        /// Closed `protocol-products` module category that refused the payload.
        kind: BaseAbiProductErrorKind,
    },
}
