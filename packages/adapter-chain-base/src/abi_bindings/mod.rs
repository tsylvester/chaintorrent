//! Internal Stage-1 `Base` EVM ABI bindings and pairing-precompile codecs over [`crate::error`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], [`pairing_capability::bn254_arkworks`], [`chain_forms_port::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This package-visible (`pub(crate)`) node folder of `adapter-chain-base` depends strictly on [`crate::error`] among sibling folders — with zero `settings`, `service_declaration`, `rpc_transport`, `archive_decoder`, `adapter`, `chain_port`, network, clock, or TLS-runtime edges — and confines all private `alloy-primitives` and `alloy-sol-types` ABI bindings alongside `EIP-2537` `BLS12-381`, `EIP-196`/`197` `BN254`, and `RIP-7212` `P-256` precompile wire adapters matching `adapter-chain-base`'s privately owned EVM Solidity Foundry `contracts/evm` counterpart suite.
//! Every untrusted ABI return payload and precompile output passes pre-parse byte-length ceilings and strict canonical `32`-byte word decoding over `EvmAbiCodec` from [`canonical_codec::evm_abi`] and `FieldFrameSchema`/`FieldFrame` from [`canonical_codec::field_frame`] before entering domain views (`XA-01@v2`), mapping every refusal onto `BaseAbiDecodeReason` and `BaseChainErrorDetail::AbiDecode` from [`crate::error`] without leaking `alloy`, `arkworks`, or Solidity counterpart types across its boundary.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `CR-09@v4`
//! - `LC-01`
//! - `LC-03`
//! - `FF-04`
//! - `R10`
//! - `LC-11`
//! - `CD-03`
//! - `LI-01`
//! - `LC08`
//! - `R-14`
//! - `S23`
//! - `BS20`
//! - `BS36`
//!
//! Architectural surface and owned types (`pub(crate)` throughout; zero production `Default` implementations; zero `Arc` or `Rc`; zero raw secrets or vendor `alloy`/`arkworks` handles; checked integer arithmetic on every offset, byte-length, word-alignment, and pagination check; zero shared variant prefix or suffix across any closed enum):
//! - Reused upstream constants (never redeclared locally):
//!   - `EVM_ABI_WORD_BYTES` (`32`) from [`canonical_codec::evm_abi`];
//!   - `EVM_PRINCIPAL_ID_BYTES` (`20`), `EVM_UINT256_ENTITLEMENT_ID_BYTES` (`32`), `BYTES64_IDENTIFIER_BYTES` (`64`), and `MAX_CONTENT_TERMS_ENCODED_BYTES` (`16_801`) from [`protocol_products::deployment_identity`];
//!   - `MERKLE_ROOT_BYTE_LENGTH` (`64`) from [`protocol_products::merkle_commitment`]; `ML_DSA_87_PUBLIC_KEY_BYTES` (`2_592`) and `ML_DSA_87_SIGNATURE_BYTES` (`4_627`) from [`protocol_products::key_commitment`]; `MAX_SWARM_LOCATOR_ENCODED_BYTES` (`4_096`) from [`protocol_products::swarm_locators`]; and `MAX_LOCATORS_PER_SWARM_OBJECT` (`8`) from [`protocol_products::compatibility_suite`];
//!   - `SCALAR_CANONICAL_BYTES` (`32`), `MAX_PAIRING_PRODUCT_PAIRS` (`32`), `BLS12_381_G1_EVM_BYTES` (`128`), `BLS12_381_G2_EVM_BYTES` (`256`), `BN254_G1_EVM_BYTES` (`64`), and `BN254_G2_EVM_BYTES` (`128`) from [`pairing_capability::pairing_trait`];
//!   - `EVM_WORD_BYTES` (`32`), `MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES` (`524_288`), and `MAX_INTENT_TRANSCRIPT_WIRE_BYTES` (`1_573_504`) from [`chain_forms_port::declaration`].
//! - Local bounded ABI, pagination, and precompile wire constants:
//!   - `EVM_FUNCTION_SELECTOR_BYTES: usize = 4` (leading `4`-byte `keccak256` Solidity function selector prefix ahead of `32`-byte ABI arguments);
//!   - `MAX_ABI_CALLDATA_BYTES: usize = 1_573_508` (`EVM_FUNCTION_SELECTOR_BYTES` plus `MAX_INTENT_TRANSCRIPT_WIRE_BYTES`, capping encoded calldata ahead of allocation under `XA-01@v2`) and `MAX_ABI_RETURN_BYTES: usize = 524_288` (`512 KiB` pre-parse ceiling on untrusted `eth_call` return payloads under `XA-01@v2`);
//!   - `MAX_AUTHORIZATION_BATCH_PAGE_SIZE: usize = 128` (bounding zero-gas paginated `evaluate_authorization_batch` queries per page so neither calldata nor return tuples exceed RPC payload ceilings under `BS36`);
//!   - `EIP2537_BLS12_PAIRING_PAIR_BYTES: usize = 384` (`128`-byte `G1` plus `256`-byte `G2`), `EIP197_BN254_PAIRING_PAIR_BYTES: usize = 192` (`64`-byte `G1` plus `128`-byte `G2`), and `EVM_PAIRING_CHECK_OUTPUT_BYTES: usize = 32` (`CR-09@v4`);
//!   - `RIP7212_P256_PRECOMPILE_ADDRESS: [u8; 20]` (`0x0000000000000000000000000000000000000100`), `RIP7212_P256_INPUT_BYTES: usize = 160` (`5 * 32`-byte `hash || r || s || x || y` attestation input), and `RIP7212_P256_OUTPUT_BYTES: usize = 32` (`[0_u8; 31] || 0x01` valid or `[0_u8; 32]` / empty invalid, attestation-only per `LC08`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and distinct nonzero `wire_code` (`1_u8..=N_u8`; `0_u8` reserved and refused so zero-initialized memory and ABI zero-padding never alias a valid variant), total lowercase snake-case `const fn name(self) -> &'static str`, `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`), returning its named `Result<Self, BaseAbiBindingError>` alias:
//!   - `BaseAbiDomain` (`BaseAbiDomainAdmissionReturn`; `Domain` at `1_u8`, `Contract` at `2_u8`, `Function` at `3_u8`, `PricingPolicy` at `4_u8`, `Precompile` at `5_u8`, `ProductError` at `6_u8`; `ALL: [Self; 6]`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set domain names as text.
//!   - `BaseContractKind` (`BaseContractKindAdmissionReturn`; `ParameterSets` at `1_u8`, `PairingLib` at `2_u8`, `DeliveryVerifier` at `3_u8`, `IdentityAccount` at `4_u8`, `Binding` at `5_u8`, `Registry` at `6_u8`, `Erc721Entitlement` at `7_u8`, `EnvelopeKeys` at `8_u8`, `Locks` at `9_u8`, `Escrow` at `10_u8`, `Claims` at `11_u8`, `VerifierKeys` at `12_u8`, `P256AttestationVerifier` at `13_u8`, `AdapterRegistry` at `14_u8`; `ALL: [Self; 14]`) enumerating every private `contracts/evm` Solidity counterpart.
//!   - `BaseAbiFunctionKind` (`BaseAbiFunctionKindAdmissionReturn`; `BindIdentityAccount`, `RotatePqKeyCommitment`, `ExecuteSignedIntent`, `RegisterEnvelopeKey`, `RegisterDeployment`, `ReadDeploymentView`, `VerifyAndSettleDelivery`, `EvaluateAuthorizationBatch`, `ReadEntitlementState`, `CreateOrWithdrawLock`, `RegisterEscrowDeployment`, `RedeemClaimVoucher`, `ReadVerifierKeyState`, `VerifyP256Attestation`, `ResolveAdapterBinding`, `ReadParameterSetStatus`; `ALL: [Self; 16]`, wire codes `1_u8..=16_u8`) exposing `const fn contract(self) -> BaseContractKind`, `const fn selector(self) -> [u8; EVM_FUNCTION_SELECTOR_BYTES]`, and `const fn is_read_only(self) -> bool`.
//!   - `BaseStageOnePricingCode` (`BaseStageOnePricingCodeAdmissionReturn`; `PlaintextZeroPrice` `"public_plaintext_zero_price"` at `1_u8`, `DogfoodFlowProof` `"public_dogfood_flow_proof"` at `2_u8`; `ALL: [Self; 2]`), omitting any confidential third-party paid-catalog variant so Stage-1 `Base` ABI encoding and decoding refuse paid confidential catalogs by construction (`LC-03`, `S23`).
//!   - `BasePairingPrecompileKind` (`BasePairingPrecompileKindAdmissionReturn`; `Eip2537Bls12G1Add` at `1_u8`, `Eip2537Bls12G1Msm` at `2_u8`, `Eip2537Bls12G2Add` at `3_u8`, `Eip2537Bls12G2Msm` at `4_u8`, `Eip2537Bls12PairingCheck` at `5_u8`, `Eip196Bn254G1Add` at `6_u8`, `Eip196Bn254G1Mul` at `7_u8`, `Eip197Bn254PairingCheck` at `8_u8`, `Rip7212P256Verify` at `9_u8`; `ALL: [Self; 9]`) exposing `const fn precompile_address(self) -> [u8; EVM_PRINCIPAL_ID_BYTES]` and `const fn expected_output_bytes(self) -> usize` (`CR-09@v4`, `LC08`).
//!   - `BaseAbiProductErrorKind` (`BaseAbiProductErrorKindAdmissionReturn`; `DeploymentIdentity` at `1_u8`, `PieceGeometry` at `2_u8`, `MerkleCommitment` at `3_u8`, `KeyCommitment` at `4_u8`, `SwarmLocators` at `5_u8`, `CredentialForms` at `6_u8`, `EnvelopeForms` at `7_u8`, `DeliveryStatements` at `8_u8`, `IntentAndVoucher` at `9_u8`, `CompatibilitySuite` at `10_u8`; `ALL: [Self; 10]`) classifying upstream `protocol-products` receipt refusals inside `BaseAbiBindingError`.
//! - Secret-free uniquely owned ABI error `BaseAbiBindingError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secrets, zero vendor `alloy` or `arkworks` error handles):
//!   - Variants mapped 1-to-1 onto `BaseAbiDecodeReason` from [`crate::error`]:
//!     - `UnknownIdentifierName { domain: BaseAbiDomain }` (`MalformedAbiPayload`), `UnknownWireCode { domain: BaseAbiDomain, wire_code: u8 }` (`OutOfRangeWordValue`), `InvalidCeilingParam { actual: usize, max_allowed: usize }` (`OutOfRangeWordValue`), `PayloadExceedsCeiling { actual_bytes: usize, max_bytes: usize }` (`MalformedAbiPayload`), and `TruncatedOrMisalignedPayload { needed_bytes: usize, actual_bytes: usize }` (`MalformedAbiPayload`);
//!     - `SelectorOrVariantMismatch { expected_function: BaseAbiFunctionKind, payload_byte_length: usize }` (`UnexpectedSelectorOrTuple`), `DirectEntitlementTransferDisabled { payload_byte_length: usize }` (`UnexpectedSelectorOrTuple`, `LC-11`), `DisallowedStageOnePricingPolicy { raw_code: u8, payload_byte_length: usize }` (`OutOfRangeWordValue`, `LC-03`, `S23`), `OutOfRangePaginationOrWord { actual_value: u64, max_allowed: u64, payload_byte_length: usize }` (`OutOfRangeWordValue`, `BS36`, `XA-01@v2`), and `MissingMandatoryContentTermsOrLocator { payload_byte_length: usize }` (`MalformedAbiPayload`, `LI-01`, `BS20`);
//!     - `CanonicalCodec { payload_byte_length: usize, source: CanonicalCodecError }` (`MalformedAbiPayload`, `Error::source` returns `Some(source)`), `PairingPrecompile { kind: BasePairingPrecompileKind, payload_byte_length: usize, source: PairingCapabilityError }` (`PairingPrecompileEncodingInvalid`, `Error::source` returns `Some(source)`), `PairingPrecompileOutputInvalid { kind: BasePairingPrecompileKind, actual_bytes: usize }` (`PairingPrecompileEncodingInvalid`), `Rip7212AttestationInputInvalid { payload_byte_length: usize }` (`PairingPrecompileEncodingInvalid`, `LC08`), `ChainFormsDeclaration { payload_byte_length: usize, source: ChainFormsDeclarationError }` (`UnexpectedSelectorOrTuple`, `Error::source` returns `Some(source)`), and `ProductReceipt { payload_byte_length: usize, kind: BaseAbiProductErrorKind }` (`MalformedAbiPayload`).
//!   - Exposes `const fn reason(&self) -> BaseAbiDecodeReason`, `const fn payload_byte_length(&self) -> usize`, and consuming `fn into_base_chain_error_detail(self) -> BaseChainErrorDetail` returning `BaseChainErrorDetail::AbiDecode { reason: self.reason(), payload_byte_length: self.payload_byte_length() }` over [`crate::error`].
//!     Rationale: projecting directly into `BaseChainErrorDetail::AbiDecode` lets `archive_decoder` and `adapter` attach their active `ChainOperation` when constructing `BaseChainError` while keeping `abi_bindings` free of any `chain-port` dependency.
//! - Four-slot EVM contract calldata encoder (`encode_base_contract_call(&BaseAbiEncodeDeps, BaseAbiEncodeParams, BaseAbiEncodePayload) -> BaseAbiEncodeReturn`, `EncodeBaseContractCallFn`) and validating untrusted-input return decoder (`decode_base_contract_return(&BaseAbiDecodeDeps, BaseAbiDecodeParams, BaseAbiDecodePayload) -> BaseAbiDecodeReturn`, `DecodeBaseContractReturnFn`):
//!   - `BaseAbiEncodeDeps {}` and `BaseAbiDecodeDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero network, clock, or TLS collaborators).
//!   - `BaseAbiEncodeParams { pub function: BaseAbiFunctionKind, pub max_calldata_bytes: usize }` (admitting `EVM_FUNCTION_SELECTOR_BYTES..=MAX_ABI_CALLDATA_BYTES`) and `BaseAbiEncodePayload` (closed sum of typed validated call arguments covering all `16` `BaseAbiFunctionKind` entrypoints over `protocol-products` boundary wrappers, `BaseStageOnePricingCode`, `ChainStatementTranscriptProduct`, and `ChainIntentTranscriptProduct` from [`chain_forms_port::declaration`]).
//!   - `EncodedBaseContractCall { pub contract: BaseContractKind, pub function: BaseAbiFunctionKind, pub selector: [u8; EVM_FUNCTION_SELECTOR_BYTES], pub calldata: Vec<u8> }` (`BaseAbiEncodeReturn = Result<EncodedBaseContractCall, BaseAbiBindingError>`).
//!   - `BaseAbiDecodeParams { pub function: BaseAbiFunctionKind, pub max_return_bytes: usize }` (admitting `EVM_ABI_WORD_BYTES..=MAX_ABI_RETURN_BYTES`), `BaseAbiDecodePayload { pub raw_return_bytes: Vec<u8> }`, and `BaseAbiDecodeReturn = Result<DecodedBaseContractReturn, BaseAbiBindingError>`:
//!     - `DecodedBaseContractReturn` enumerates `DeploymentView` (`FF-04` `DeploymentId`, `BaseStageOnePricingCode` `LC-03`/`S23`, `ContentTermsProduct` `LI-01`, `PieceGeometryProduct`, `MerkleRoot`, `SwarmLocatorProduct` list `BS20`, `CompatibilityStatementProduct`), `AuthorizationBatchPage` (`BS36` bounded page items + next cursor), and `EntitlementStateView` (`R10` dynamic unbounded supply `uint256` + `LC-11` direct-transfer-disabled & recorded-envelope invariants).
//!     - Also enumerates `DeliverySettlementReceiptView` (`CD-03`), `IdentityBindingView` (`LC-01` Day-1 `bytes64` `pq_key_commitment`), `AdapterBindingView` (`R-14` `20`-byte `EvmBytes20` `PrincipalId`), `P256AttestationResultView` (`LC08`), `VerifierKeyStatusView`, `ParameterSetStatusView`, and `BooleanAckView`.
//! - Four-slot EVM precompile wire encoder (`encode_base_precompile_call(&BasePrecompileCodecDeps, BasePrecompileEncodeParams, BasePrecompileEncodePayload) -> BasePrecompileEncodeReturn`, `EncodeBasePrecompileCallFn`) and validating untrusted-input precompile return decoder (`decode_base_precompile_return(&BasePrecompileCodecDeps, BasePrecompileDecodeParams, BasePrecompileDecodePayload) -> BasePrecompileDecodeReturn`, `DecodeBasePrecompileReturnFn`):
//!   - `BasePrecompileCodecDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), encapsulating `Bls12_381ArkworksCapability` from [`pairing_capability::bls12_381_arkworks`] and `Bn254ArkworksPairingCapability` from [`pairing_capability::bn254_arkworks`] through `IPairingCapability` from [`pairing_capability::pairing_trait`] with zero leaked `arkworks` types.
//!   - `BasePrecompileEncodeParams { pub kind: BasePairingPrecompileKind }`, `BasePrecompileEncodePayload` (closed sum of `EIP-2537` `BLS12-381` `G1`/`G2` points/scalars/pairs up to `MAX_PAIRING_PRODUCT_PAIRS`, `EIP-196`/`197` `BN254` `G1`/`G2` points/scalars/pairs up to `MAX_PAIRING_PRODUCT_PAIRS`, and `RIP-7212` `P-256` `hash || r || s || x || y` attestation tuples `LC08`), and `EncodedBasePrecompileCall { pub kind: BasePairingPrecompileKind, pub precompile_address: [u8; EVM_PRINCIPAL_ID_BYTES], pub input_bytes: Vec<u8> }` (`BasePrecompileEncodeReturn = Result<EncodedBasePrecompileCall, BaseAbiBindingError>`).
//!   - `BasePrecompileDecodeParams { pub kind: BasePairingPrecompileKind }`, `BasePrecompileDecodePayload { pub raw_output_bytes: Vec<u8> }`, and `DecodedBasePrecompileReturn` (closed sum of validated on-curve prime-subgroup `EvmPrecompile` encoded `G1`/`G2` point bytes, boolean pairing-check verdict, or `RIP-7212` boolean attestation verdict; `BasePrecompileDecodeReturn = Result<DecodedBasePrecompileReturn, BaseAbiBindingError>`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for every owned params, payload, and view struct, plus standalone function mocks `mock_encode_base_contract_call`, `mock_decode_base_contract_return`, `mock_encode_base_precompile_call`, and `mock_decode_base_precompile_return`.
//!   - Named `proptest` strategy aliases (`BoxedStrategy<...>`) for valid ABI return and precompile outputs (`arb_valid_base_contract_return_bytes`, `arb_valid_base_precompile_output_bytes`) and shrinking malformed ABI-encoding generators (`arb_malformed_base_contract_return_bytes`, `arb_malformed_base_precompile_output_bytes`) composing `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`], oversized buffers, truncated/misaligned words, non-canonical zero padding, disallowed Stage-1 confidential pricing codes, out-of-range `BS36` batch page sizes, off-curve or non-subgroup `BLS12-381`/`BN254` points, and non-canonical `RIP-7212` output words.
//!   - Persisted fuzz regression fixture `BaseAbiFuzzRegressionCase { pub function: BaseAbiFunctionKind, pub precompile: Option<BasePairingPrecompileKind>, pub raw_input: Vec<u8> }` (`BaseAbiFuzzRegressionCaseOverrides`, `build_base_abi_fuzz_regression_case`, `base_abi_fuzz_regression_cases`) replayed by unit tests alongside coverage-guided fuzz target `fuzz/fuzz_targets/abi_bindings.rs` seeded from `arb_malformed_base_contract_return_bytes` and `arb_malformed_base_precompile_output_bytes`, configured with maximum input length `MAX_ABI_RETURN_BYTES` (`524_288` bytes), bounded run count/duration (`10_000` runs or `60` seconds per campaign), and scheduled cadence executed exclusively by `orchestrate`-dispatched `run-checks` (`XA-01@v2`).
//!
//! Branches (closed-set identifier `name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, `TryFrom<u8>`, and canonical `ALL` / `Ord` ordering across `BaseAbiDomain`, `BaseContractKind`, `BaseAbiFunctionKind`, `BaseStageOnePricingCode`, `BasePairingPrecompileKind`, and `BaseAbiProductErrorKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members across every owned closed-set enum's `ALL` slice are compared under `PartialOrd` / `Ord` and collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order with zero hand-written `Ord` implementations. Dependency: `Ord::cmp` and each identifier's `wire_code`. Outcome: every `ALL` slice and `wire_code` sequence is strictly ascending, and `BTreeSet` iteration reproduces `ALL`.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `BaseAbiDomain`, `BaseContractKind`, `BaseAbiFunctionKind`, `BaseStageOnePricingCode`, `BasePairingPrecompileKind`, or `BaseAbiProductErrorKind` is queried via `name(self)`, `wire_code(self)`, `contract(self)`, `selector(self)`, `is_read_only(self)`, `precompile_address(self)`, or `expected_output_bytes(self)`. Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, nonzero `u8` wire code in `1_u8..=N_u8` (`0_u8` reserved outside `ALL`), `4`-byte selector, or precompile metadata. Dependency: none. Outcome: returns the exact static spelling, nonzero `u8` wire code, selector, address, or byte width.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary text `name: &str` matches a canonical spelling in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `name` to its unique typed identifier variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<&str>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary text `name: &str` matches no canonical spelling in the target identifier's `ALL` slice (including empty, uppercase, padded, or unknown spellings). Decision: fails closed at the text intake boundary with the target `BaseAbiDomain` without retaining untrusted text (`XA-01@v2`). Dependency: none. Outcome: returns `Err(BaseAbiBindingError::UnknownIdentifierName { domain })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: `wire_code: u8` matches a declared nonzero code in `1_u8..=N_u8` for the target closed set. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<u8>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `wire_code == 0_u8` or `wire_code > N_u8` for the target closed set (including any unrecognized pricing-policy code outside `BaseStageOnePricingCode::ALL`). Decision: fails closed on reserved zero or out-of-range wire code (`XA-01@v2`, `LC-03`, `S23`). Dependency: none. Outcome: returns `Err(BaseAbiBindingError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`BaseAbiBindingError::reason`, `payload_byte_length`, `into_base_chain_error_detail`, `std::error::Error::source`, and secret-free `Debug` / `Display`):
//! - `BRANCH-ABI-ERROR-DETAIL-MAPPING`: Condition: `reason(&self)`, `payload_byte_length(&self)`, or `into_base_chain_error_detail(self)` is called on any `BaseAbiBindingError` variant. Decision: exhaustive `match` with zero wildcard arms projects each variant onto its exact `BaseAbiDecodeReason` (`MalformedAbiPayload`, `UnexpectedSelectorOrTuple`, `PairingPrecompileEncodingInvalid`, or `OutOfRangeWordValue`) and constructs `BaseChainErrorDetail::AbiDecode { reason, payload_byte_length }` from [`crate::error`]. Dependency: `BaseAbiDecodeReason` and `BaseChainErrorDetail` from [`crate::error`]. Outcome: returns the exact `BaseAbiDecodeReason`, `usize` byte length, or `BaseChainErrorDetail::AbiDecode`.
//! - `BRANCH-ABI-ERROR-SOURCE-CHAIN`: Condition: `std::error::Error::source(&self)` or secret-free `Debug`/`Display` is called on `BaseAbiBindingError`. Decision: returns `Some(source)` unchanged for `CanonicalCodec`, `PairingPrecompile`, and `ChainFormsDeclaration`, returns `None` for all local variants, and formats only canonical `name()` spellings, numeric byte lengths, and delegated inner-error `Display` with zero raw payload or secret bytes. Dependency: `BaseAbiDomain::name`, `BaseAbiFunctionKind::name`, `BasePairingPrecompileKind::name`, and `BaseAbiProductErrorKind::name`. Outcome: returns lossless `Option<&(dyn std::error::Error + 'static)>` or secret-free `std::fmt::Result`.
//!
//! Branches (`encode_base_contract_call`):
//! - `BRANCH-ENCODE-CALL-INVALID-CEILING-OR-VARIANT-MISMATCH`: Condition: `params.max_calldata_bytes < EVM_FUNCTION_SELECTOR_BYTES`, `params.max_calldata_bytes > MAX_ABI_CALLDATA_BYTES`, or `payload`'s closed variant does not match `params.function`. Decision: refuses invalid ceiling parameters or function/payload mismatches ahead of ABI serialization (`XA-01@v2`). Dependency: none. Outcome: returns `Err(BaseAbiBindingError::InvalidCeilingParam { actual, max_allowed })` or `Err(BaseAbiBindingError::SelectorOrVariantMismatch { expected_function: params.function, payload_byte_length: 0 })`.
//! - `BRANCH-ENCODE-CALL-DIRECT-TRANSFER-REFUSAL`: Condition: an entitlement call attempts direct transfer or approval without a recorded delivery envelope (`LC-11`). Decision: refuses disallowed Stage-1 `Base` entitlement transitions before ABI word framing. Dependency: none. Outcome: returns `Err(BaseAbiBindingError::DirectEntitlementTransferDisabled { payload_byte_length: 0 })`.
//! - `BRANCH-ENCODE-CALL-PAGINATION-OR-PRODUCT-INVARIANT-REFUSAL`:
//!   Condition: an `EvaluateAuthorizationBatch` payload requests `page_size == 0` or `page_size > MAX_AUTHORIZATION_BATCH_PAGE_SIZE` (`BS36`), a `RegisterDeployment` payload omits mandatory `LI-01` `ContentTermsProduct` or `BS20` `SwarmLocatorProduct`s (or exceeds `MAX_LOCATORS_PER_SWARM_OBJECT`), an `R-14` `AdapterRegistry` or `Registry` principal is not `PrincipalIdFormDescriptor::EvmBytes20`, or an embedded `protocol-products` / `ChainStatementTranscriptProduct` / `ChainIntentTranscriptProduct` fails `decode_receipt`.
//!   Decision: verifies all Stage-1 `Base` domain invariants and receipt conformance before serialization (`LC-01`, `FF-04`, `R10`, `CD-03`, `LI-01`, `R-14`, `BS20`, `BS36`, `CR-09@v4`).
//!   Dependency: receipt decoders from [`chain_forms_port::declaration`] and `protocol-products`.
//!   Outcome: returns `Err(BaseAbiBindingError::OutOfRangePaginationOrWord { .. })`, `Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator { .. })`, `Err(BaseAbiBindingError::ChainFormsDeclaration { .. })`, or `Err(BaseAbiBindingError::ProductReceipt { .. })`.
//! - `BRANCH-ENCODE-CALL-CODEC-OR-CEILING-REFUSAL`: Condition: `EvmAbiCodec::encode_frame` over `FieldFrameSchema`/`FieldFrame` fails or checked `EVM_FUNCTION_SELECTOR_BYTES.checked_add(abi_bytes.len())` overflows or exceeds `params.max_calldata_bytes`. Decision: enforces canonical `32`-byte ABI framing and the caller's calldata ceiling ahead of returning wire bytes (`XA-01@v2`). Dependency: `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`] and `FieldFrameSchema`/`FieldFrame` from [`canonical_codec::field_frame`]. Outcome: returns `Err(BaseAbiBindingError::CanonicalCodec { .. })` or `Err(BaseAbiBindingError::PayloadExceedsCeiling { actual_bytes, max_bytes: params.max_calldata_bytes })`.
//! - `BRANCH-ENCODE-CALL-SUCCESS`: Condition: ceiling, variant alignment, Stage-1 `Base` invariants, receipt conformance, and canonical `32`-byte ABI encoding all succeed within `params.max_calldata_bytes`. Decision: prepends `params.function.selector()` ahead of the canonical `EvmAbiCodec` frame using checked buffer sizing and zero vendor type leakage (`CR-09@v4`, `LC-01`, `LC-03`, `FF-04`, `R10`, `LC-11`, `CD-03`, `LI-01`, `LC08`, `R-14`, `S23`, `BS20`, `BS36`). Dependency: `BaseAbiFunctionKind::{contract, selector}`, `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(EncodedBaseContractCall { contract, function, selector, calldata })`.
//!
//! Branches (`decode_base_contract_return`):
//! - `BRANCH-DECODE-RETURN-INVALID-CEILING-OR-OVERSIZED`: Condition: `params.max_return_bytes < EVM_ABI_WORD_BYTES`, `params.max_return_bytes > MAX_ABI_RETURN_BYTES`, or `payload.raw_return_bytes.len() > params.max_return_bytes`. Decision: enforces pre-parse return-data byte ceilings strictly ahead of ABI parsing and allocation (`XA-01@v2`). Dependency: none. Outcome: returns `Err(BaseAbiBindingError::InvalidCeilingParam { actual, max_allowed })` or `Err(BaseAbiBindingError::PayloadExceedsCeiling { actual_bytes, max_bytes: params.max_return_bytes })`.
//! - `BRANCH-DECODE-RETURN-TRUNCATED-OR-NON-CANONICAL-ABI`: Condition: `payload.raw_return_bytes` is empty, not a `32`-byte multiple, truncated relative to `params.function`'s `FieldFrameSchema`, or fails `EvmAbiCodec::decode_frame` (non-canonical padding, invalid dynamic offset, out-of-bounds dynamic length, or trailing bytes). Decision: delegates strict canonical `32`-byte word decoding to `EvmAbiCodec::decode_frame` over the target function's `FieldFrameSchema` (`XA-01@v2`, `CR-09@v4`). Dependency: `EvmAbiCodec::decode_frame` from [`canonical_codec::evm_abi`] and `FieldFrameSchema` from [`canonical_codec::field_frame`]. Outcome: returns `Err(BaseAbiBindingError::TruncatedOrMisalignedPayload { .. })` or `Err(BaseAbiBindingError::CanonicalCodec { payload_byte_length, source })`.
//! - `BRANCH-DECODE-RETURN-PRICING-OR-PAGINATION-OUT-OF-RANGE`: Condition: decoded return words carry a Stage-1 pricing-policy code outside `BaseStageOnePricingCode::ALL` (`LC-03`, `S23`), a `BS36` `EvaluateAuthorizationBatch` page length exceeding `MAX_AUTHORIZATION_BATCH_PAGE_SIZE`, an `R10` or `LC-11` entitlement state reporting direct transfers or approvals enabled, or an out-of-range word value. Decision: fails closed on disallowed Stage-1 pricing policies, oversized pagination responses, or violated `LC-11` invariants. Dependency: `BaseStageOnePricingCode::try_from_wire_code`. Outcome: returns `Err(BaseAbiBindingError::DisallowedStageOnePricingPolicy { .. })`, `Err(BaseAbiBindingError::OutOfRangePaginationOrWord { .. })`, or `Err(BaseAbiBindingError::DirectEntitlementTransferDisabled { .. })`.
//! - `BRANCH-DECODE-RETURN-PRODUCT-RECEIPT-OR-INVARIANT-REFUSAL`: Condition: decoded ABI tuple fields fail `protocol-products` construction or `decode_receipt` (such as all-zero `FF-04` `DeploymentId`, all-zero `R-14` `20`-byte `EvmBytes20` `PrincipalId`, missing or malformed `LI-01` `ContentTermsProduct`, empty or malformed `BS20` `SwarmLocatorProduct` list, all-zero `LC-01` `bytes64` `pq_key_commitment`, or non-canonical `RIP-7212` `LC08` boolean word). Decision: constructs and validates every owned `protocol-products` boundary wrapper strictly before returning a decoded view. Dependency: `try_new` and `decode_receipt` across `protocol-products`. Outcome: returns `Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator { .. })` or `Err(BaseAbiBindingError::ProductReceipt { payload_byte_length, kind })`.
//! - `BRANCH-DECODE-RETURN-SUCCESS`: Condition: pre-parse ceiling, canonical `EvmAbiCodec::decode_frame`, Stage-1 policy/pagination/`LC-11` checks, and `protocol-products` receipt validation all succeed. Decision: returns the typed `DecodedBaseContractReturn` variant matching `params.function` with zero vendor types exposed. Dependency: `EvmAbiCodec::decode_frame` from [`canonical_codec::evm_abi`] and `protocol-products` constructors. Outcome: returns `Ok(DecodedBaseContractReturn)`.
//!
//! Branches (`encode_base_precompile_call`):
//! - `BRANCH-ENCODE-PRECOMPILE-ARITY-OR-PAIRING-REFUSAL`:
//!   Condition: `payload`'s closed variant does not match `params.kind`, an MSM or pairing-check batch is empty or exceeds `MAX_PAIRING_PRODUCT_PAIRS` (`32`), or any `BLS12-381` (`EIP-2537`) or `BN254` (`EIP-196`/`197`) point or scalar fails validation through `IPairingCapability::{decode_g1, decode_g2, decode_scalar}` (off-curve, non-subgroup, non-canonical field padding, or scalar >= modulus `r`).
//!   Decision: validates every algebraic operand via `Bls12_381ArkworksCapability` or `Bn254ArkworksPairingCapability` ahead of precompile wire concatenation (`CR-09@v4`, `XA-01@v2`).
//!   Dependency: `IPairingCapability` from [`pairing_capability::pairing_trait`], `Bls12_381ArkworksCapability` from [`pairing_capability::bls12_381_arkworks`], and `Bn254ArkworksPairingCapability` from [`pairing_capability::bn254_arkworks`].
//!   Outcome: returns `Err(BaseAbiBindingError::OutOfRangePaginationOrWord { .. })` or `Err(BaseAbiBindingError::PairingPrecompile { kind: params.kind, payload_byte_length, source })`.
//! - `BRANCH-ENCODE-PRECOMPILE-RIP7212-INPUT-REFUSAL`: Condition: `params.kind == BasePairingPrecompileKind::Rip7212P256Verify` and any of `message_hash`, `r`, `s`, `public_key_x`, or `public_key_y` is all-zero or violates canonical `P-256` curve/scalar range (`LC08`). Decision: refuses degenerate or out-of-range `RIP-7212` `P-256` attestation operands ahead of forming the `160`-byte precompile input. Dependency: none. Outcome: returns `Err(BaseAbiBindingError::Rip7212AttestationInputInvalid { payload_byte_length: RIP7212_P256_INPUT_BYTES })`.
//! - `BRANCH-ENCODE-PRECOMPILE-SUCCESS`: Condition: all operands match `params.kind` and pass `IPairingCapability` or `RIP-7212` validation. Decision: encodes `EIP-2537` (`128`-byte `G1`, `256`-byte `G2`, `32`-byte scalar), `EIP-196`/`197` (`64`-byte `G1`, `128`-byte `G2`, `32`-byte scalar), or `RIP-7212` (`160`-byte `hash || r || s || x || y`) wire bytes using checked length arithmetic and pairs them with `params.kind.precompile_address()` (`CR-09@v4`, `LC08`). Dependency: `IPairingCapability::{encode_g1, encode_g2, encode_scalar}` from [`pairing_capability::pairing_trait`]. Outcome: returns `Ok(EncodedBasePrecompileCall { kind: params.kind, precompile_address, input_bytes })`.
//!
//! Branches (`decode_base_precompile_return`):
//! - `BRANCH-DECODE-PRECOMPILE-OUTPUT-LENGTH-OR-BOOLEAN-REFUSAL`: Condition: `payload.raw_output_bytes.len()` disagrees with `params.kind.expected_output_bytes()` (other than canonical `0`-byte false return on `Rip7212P256Verify`), or a `32`-byte boolean output word (`Eip2537Bls12PairingCheck`, `Eip197Bn254PairingCheck`, `Rip7212P256Verify`) has non-zero leading `31` bytes or `word[31] > 0x01`. Decision: enforces exact precompile return width and canonical `32`-byte boolean word encoding (`XA-01@v2`, `CR-09@v4`, `LC08`). Dependency: `BasePairingPrecompileKind::expected_output_bytes`. Outcome: returns `Err(BaseAbiBindingError::PairingPrecompileOutputInvalid { kind: params.kind, actual_bytes })`.
//! - `BRANCH-DECODE-PRECOMPILE-POINT-SUBGROUP-REFUSAL`:
//!   Condition: `params.kind` is a point-returning precompile (`Eip2537Bls12G1Add`, `Eip2537Bls12G1Msm`, `Eip2537Bls12G2Add`, `Eip2537Bls12G2Msm`, `Eip196Bn254G1Add`, or `Eip196Bn254G1Mul`), `payload.raw_output_bytes.len() == params.kind.expected_output_bytes()`, and `IPairingCapability::{decode_g1, decode_g2}` under `SourceGroupEncodingFormat::EvmPrecompile` rejects non-canonical padding, out-of-field coordinates, off-curve points, or non-prime-subgroup coset points.
//!   Decision: validates returned precompile points strictly against prime-order subgroup membership before admitting them (`CR-09@v4`, `XA-01@v2`).
//!   Dependency: `IPairingCapability::{decode_g1, decode_g2}` from [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], and [`pairing_capability::bn254_arkworks`].
//!   Outcome: returns `Err(BaseAbiBindingError::PairingPrecompile { kind: params.kind, payload_byte_length, source })`.
//! - `BRANCH-DECODE-PRECOMPILE-SUCCESS`: Condition: precompile return width, canonical boolean word (or `0`-byte `RIP-7212` false), or on-curve prime-subgroup point decoding succeeds. Decision: returns the typed `DecodedBasePrecompileReturn` variant (`EvmPrecompile` point bytes or `bool` verdict) with zero leaked `arkworks` types. Dependency: `IPairingCapability` from [`pairing_capability::pairing_trait`]. Outcome: returns `Ok(DecodedBasePrecompileReturn)`.

mod contract_decode;
mod contract_encode;
mod contract_subframes;
mod contract_suite_subframes;
mod error_fmt;
mod identifiers;
mod identifiers_precompile;
mod interface;
mod interface_codecs;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_precompile;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod precompile_codec;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract;
#[cfg(test)]
mod test_precompile;

pub use self::contract_decode::decode_base_contract_return;
pub use self::contract_encode::encode_base_contract_call;
pub use self::interface::{
    BaseAbiBindingError, BaseAbiDomain, BaseAbiDomainAdmissionReturn, BaseAbiFunctionKind,
    BaseAbiFunctionKindAdmissionReturn, BaseAbiProductErrorKind,
    BaseAbiProductErrorKindAdmissionReturn, BaseContractKind, BaseContractKindAdmissionReturn,
    BasePairingPrecompileKind, BasePairingPrecompileKindAdmissionReturn, BaseStageOnePricingCode,
    BaseStageOnePricingCodeAdmissionReturn, EIP197_BN254_PAIRING_PAIR_BYTES,
    EIP2537_BLS12_PAIRING_PAIR_BYTES, EVM_FUNCTION_SELECTOR_BYTES, EVM_PAIRING_CHECK_OUTPUT_BYTES,
    MAX_ABI_CALLDATA_BYTES, MAX_ABI_RETURN_BYTES, MAX_AUTHORIZATION_BATCH_PAGE_SIZE,
    RIP7212_P256_INPUT_BYTES, RIP7212_P256_OUTPUT_BYTES, RIP7212_P256_PRECOMPILE_ADDRESS,
};
pub use self::interface_codecs::{
    BaseAbiDecodeDeps, BaseAbiDecodeParams, BaseAbiDecodePayload, BaseAbiDecodeReturn,
    BaseAbiEncodeDeps, BaseAbiEncodeParams, BaseAbiEncodePayload, BaseAbiEncodeReturn,
    BaseAdapterBindingView, BaseAuthorizationBatchItem, BaseAuthorizationBatchPage,
    BaseBooleanAckView, BaseDeliverySettlementReceiptView, BaseDeploymentView,
    BaseEntitlementStateView, BaseIdentityBindingView, BaseP256AttestationResultView,
    BaseParameterSetStatusView, BasePrecompileCodecDeps, BasePrecompileDecodeParams,
    BasePrecompileDecodePayload, BasePrecompileDecodeReturn, BasePrecompileEncodeParams,
    BasePrecompileEncodePayload, BasePrecompileEncodeReturn, BaseVerifierKeyStatusView,
    Bls12G1MsmTerm, Bls12G2MsmTerm, Bls12PairingPair, Bn254PairingPair, DecodeBaseContractReturnFn,
    DecodeBasePrecompileReturnFn, DecodedBaseContractReturn, DecodedBasePrecompileReturn,
    EncodeBaseContractCallFn, EncodeBasePrecompileCallFn, EncodedBaseContractCall,
    EncodedBasePrecompileCall, Rip7212P256AttestationInput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_codecs::{
    BaseAbiFuzzRegressionCase, MalformedBaseContractReturnBytesStrategy,
    MalformedBasePrecompileOutputBytesStrategy, ValidBaseContractReturnBytesStrategy,
    ValidBasePrecompileOutputBytesStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BaseAbiDecodeDepsOverrides, BaseAbiDecodeParamsOverrides, BaseAbiDecodePayloadOverrides,
    BaseAbiEncodeDepsOverrides, BaseAbiEncodeParamsOverrides, BaseAdapterBindingViewOverrides,
    BaseAuthorizationBatchItemOverrides, BaseAuthorizationBatchPageOverrides,
    BaseBooleanAckViewOverrides, BaseDeliverySettlementReceiptViewOverrides,
    BaseDeploymentViewOverrides, BaseEntitlementStateViewOverrides,
    BaseIdentityBindingViewOverrides, BaseP256AttestationResultViewOverrides,
    BaseParameterSetStatusViewOverrides, BaseVerifierKeyStatusViewOverrides,
    build_base_abi_decode_deps, build_base_abi_decode_params, build_base_abi_decode_payload,
    build_base_abi_encode_deps, build_base_abi_encode_params,
    build_base_abi_encode_payload_for_function, build_base_adapter_binding_view,
    build_base_authorization_batch_item, build_base_authorization_batch_page,
    build_base_boolean_ack_view, build_base_delivery_settlement_receipt_view,
    build_base_deployment_view, build_base_entitlement_state_view,
    build_base_identity_binding_view, build_base_p256_attestation_result_view,
    build_base_parameter_set_status_view, build_base_verifier_key_status_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_precompile::{
    BaseAbiFuzzRegressionCaseOverrides, BasePrecompileCodecDepsOverrides,
    BasePrecompileDecodeParamsOverrides, BasePrecompileDecodePayloadOverrides,
    BasePrecompileEncodeParamsOverrides, Rip7212P256AttestationInputOverrides,
    base_abi_fuzz_regression_cases, build_base_abi_fuzz_regression_case,
    build_base_precompile_codec_deps, build_base_precompile_decode_params,
    build_base_precompile_decode_payload, build_base_precompile_encode_params,
    build_base_precompile_encode_payload_for_kind, build_rip7212_p256_attestation_input,
    mock_decode_base_contract_return, mock_decode_base_precompile_return,
    mock_encode_base_contract_call, mock_encode_base_precompile_call, sample_bls12_g1_evm_bytes,
    sample_bls12_g2_evm_bytes, sample_bn254_g1_evm_bytes, sample_bn254_g2_evm_bytes,
    sample_canonical_scalar_bytes,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_malformed_base_contract_return_bytes, arb_malformed_base_precompile_output_bytes,
    arb_valid_base_contract_return_bytes, arb_valid_base_precompile_output_bytes,
};
pub use self::precompile_codec::{decode_base_precompile_return, encode_base_precompile_call};
