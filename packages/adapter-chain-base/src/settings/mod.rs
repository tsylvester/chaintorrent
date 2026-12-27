//! Stage-1 `Base` chain adapter pre-fold configuration admission (`ChainIdentifier::Base`) over [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], [`chain_forms_port::declaration`], [`chain_port::ledger_views`], and [`chain_port::declaration`].
//!
//! This leaf folder of `adapter-chain-base` sits directly beneath `src/lib.rs` with zero sibling-folder, network, RPC, TLS-runtime, filesystem, or clock dependencies.
//! It narrows untrusted raw JSON bytes or `serde_json::Value` configuration documents at the process boundary ahead of the DAG fold, enforcing explicit pre-parse byte-length, nesting-depth, object-key-count, and string-length ceilings (`XA-01@v2`) before admitting bounded Stage-1 `Base` operational parameters:
//! - `0-RTT`-rejecting `XA-11@v2` TLS 1.3 transport profiles (`RFC 10024` `0x11ED` `SecP384r1MlKem1024` primary / `0x11EC` `X25519MlKem768` floor, `TLS_AES_256_GCM_SHA384` `0x1302`, disabled classical-only ECDHE and `KyberDraft`, mandatory `FIPS 203` `ek` validation and hedged RNG, and `zero_rtt_early_data_enabled == false`) over [`protocol_products::key_commitment`];
//! - Distinct HTTPS-only quorum RPC and archive endpoint lists sized to satisfy 2-of-3 quorum reads (`MIN_QUORUM_ENDPOINT_COUNT` from [`chain_port::declaration`]) without plaintext schemes, embedded credentials, queries, or fragments;
//! - Validated `CAIP-2` `eip155:<chain_id>` chain identity over [`protocol_products::intent_and_voucher_forms`], distinct non-zero `20`-byte `Registry` and `AdapterRegistry` contract addresses (`R-14`) over [`protocol_products::deployment_identity`] and [`chain_port::declaration`], and Stage-1 `Base` `$0.00` public-plaintext plus optional public open-source dogfood pricing-policy selection (`LC-03`) over [`chain_port::ledger_views`] and [`chain_port::declaration`];
//! - Bounded OP-Stack `Base` L2+L1 gas-oracle parameters, per-call deadlines, and `XA-10@v3` exponential retry-backoff ceilings and attempt budgets with declared shipped defaults aligned with `settings-catalogue` operational bounds; and
//! - A distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal error (`BaseSettingsRefusal`) carrying zero `From` conversion to `ChainError` or `ServiceDeclarationRefusal`.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `LC-03`
//! - `XA-10@v3`
//! - `XA-11@v2`
//! - `R-14`
//!
//! Architectural surface and owned types (zero production `Default` implementations; zero raw secrets, private keys, or credentials; checked integer arithmetic on every production bound and length check; zero shared variant prefix or suffix across closed enums):
//! - Reused upstream constants and local bounded ceilings and shipped defaults:
//!   - Reused upstream constants (never redeclared locally): `EVM_PRINCIPAL_ID_BYTES` (`20`) and `BYTES64_IDENTIFIER_BYTES` (`64`) from [`protocol_products::deployment_identity`]; `TLS_GROUP_SECP384R1_MLKEM1024_CODE` (`0x11ED_u16`), `TLS_GROUP_X25519_MLKEM768_CODE` (`0x11EC_u16`), and `TLS_CIPHER_SUITE_AES_256_GCM_SHA384_CODE` (`0x1302_u16`) from [`protocol_products::key_commitment`]; and `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`) and `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) from [`chain_port::declaration`].
//!   - Pre-parse JSON intake ceilings (`XA-01@v2`): `MAX_SETTINGS_DOCUMENT_BYTES: usize = 65_536` (`64 KiB` pre-parse byte ceiling ahead of `serde_json` deserialization), `MAX_SETTINGS_JSON_DEPTH: usize = 8` (bounding nesting depth against stack exhaustion), `MAX_SETTINGS_OBJECT_KEYS: usize = 32` (bounding per-object key count against hash-table flooding), `MAX_SETTINGS_STRING_BYTES: usize = 512` (bounding single string allocations while enclosing HTTPS URLs and `0x`-prefixed hex literals), `MIN_ENDPOINT_URL_BYTES: usize = 10` (shortest `"https://"` plus non-empty authority), and `MAX_ENDPOINT_URL_BYTES: usize = 512`.
//!   - Endpoint-list and `Base` chain-ID constants (`XA-11@v2`, `R-14`): `MIN_RPC_ENDPOINTS: usize = 3` (matching `MIN_QUORUM_ENDPOINT_COUNT` so 2-of-3 quorum views always hold at least three distinct endpoints), `MAX_RPC_ENDPOINTS: usize = 16` (aligned with `settings-catalogue` quorum endpoint ceiling), `MIN_ARCHIVE_ENDPOINTS: usize = 1` (requiring at least one archive endpoint for `E_n` calldata/event recovery), `MAX_ARCHIVE_ENDPOINTS: usize = 8`, `BASE_MAINNET_CHAIN_ID: u64 = 8_453`, and `BASE_SEPOLIA_CHAIN_ID: u64 = 84_532`.
//!   - Call-deadline and `XA-10@v3` exponential retry-backoff bounds and shipped defaults (aligned with `settings-catalogue` adapter timing ceilings): `MIN_CALL_DEADLINE_MILLIS: u64 = 100`, `MAX_CALL_DEADLINE_MILLIS: u64 = 120_000`, `DEFAULT_CALL_DEADLINE_MILLIS: u64 = 10_000`; `MAX_RETRY_ATTEMPTS: u8 = 5`, `DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3` (`0` disables retries cleanly); `MIN_RETRY_BASE_BACKOFF_MILLIS: u64 = 25`, `MAX_RETRY_BASE_BACKOFF_MILLIS: u64 = 30_000`, `DEFAULT_RETRY_BASE_BACKOFF_MILLIS: u64 = 250`; and `MIN_RETRY_MAX_BACKOFF_MILLIS: u64 = 25`, `MAX_RETRY_MAX_BACKOFF_MILLIS: u64 = 60_000`, `DEFAULT_RETRY_MAX_BACKOFF_MILLIS: u64 = 5_000`.
//!   - Gas-oracle and OP-Stack L2+L1 fee-estimation bounds and shipped defaults (integer basis points and wei avoiding floating-point nondeterminism): `MIN_GAS_FEE_MULTIPLIER_BPS: u32 = 10_000` (`1.00x` floor), `MAX_GAS_FEE_MULTIPLIER_BPS: u32 = 50_000` (`5.00x` ceiling), `DEFAULT_GAS_FEE_MULTIPLIER_BPS: u32 = 12_500` (`1.25x`); `MIN_PRIORITY_FEE_WEI: u128 = 1`, `MAX_PRIORITY_FEE_WEI: u128 = 1_000_000_000_000` (`1_000 gwei`), `DEFAULT_PRIORITY_FEE_WEI: u128 = 100_000_000` (`0.1 gwei`).
//!     Also defines `MIN_MAX_FEE_PER_GAS_WEI: u128 = 1`, `MAX_MAX_FEE_PER_GAS_WEI: u128 = 10_000_000_000_000` (`10_000 gwei`), `DEFAULT_MAX_FEE_PER_GAS_WEI: u128 = 50_000_000_000` (`50 gwei`); `MIN_L1_DATA_FEE_BUFFER_BPS: u32 = 10_000` (`1.00x`), `MAX_L1_DATA_FEE_BUFFER_BPS: u32 = 30_000` (`3.00x`), `DEFAULT_L1_DATA_FEE_BUFFER_BPS: u32 = 11_500` (`1.15x`); and `MIN_FEE_HISTORY_BLOCKS: u16 = 1`, `MAX_FEE_HISTORY_BLOCKS: u16 = 64`, `DEFAULT_FEE_HISTORY_BLOCKS: u16 = 8`.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and distinct nonzero `wire_code` (`1_u8..=N_u8`; `0_u8` reserved and refused so zero-initialized or scrubbed memory never aliases a valid variant), total lowercase snake-case `const fn name(self) -> &'static str`, `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`, where `<Identifier>AdmissionReturn = Result<Self, BaseSettingsRefusal>`):
//!   - `BaseSettingsDomain` (`BaseSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `SettingKey`, `EndpointRole`, `NumericBoundField`; `ALL: [Self; 5]`, spellings `"domain"`, `"schema_version"`, `"setting_key"`, `"endpoint_role"`, `"numeric_bound_field"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set domain names as text.
//!   - `BaseSettingsSchemaVersion` (`BaseSettingsSchemaVersionAdmissionReturn`; `V1`; `ALL: [Self; 1]`, spelling `"v1"`, wire code `1_u8`) identifying the additive JSON configuration document schema version (`XA-01@v2`).
//!   - `BaseSettingKey` (`BaseSettingKeyAdmissionReturn`; `SchemaVersion`, `ChainId`, `RpcEndpoints`, `ArchiveEndpoints`, `RegistryContract`, `AdapterRegistryContract`, `PricingPolicySet`, `TlsProfile`, `CallDeadlineMillis`, `MaxRetryAttempts`, `RetryBaseBackoffMillis`, `RetryMaxBackoffMillis`, `GasOracle`, `PreferOwnNode`; `ALL: [Self; 14]`, canonical lowercase snake-case spellings `"schema_version"` through `"prefer_own_node"`, wire codes `1_u8..=14_u8`) enumerating every admitted top-level JSON configuration key so unknown keys fail closed as `BaseSettingsRefusal::UnknownSettingKey`.
//!   - `BaseEndpointRole` (`BaseEndpointRoleAdmissionReturn`; `QuorumRpc` `"quorum_rpc"` at `1_u8`, `ArchiveHistory` `"archive_history"` at `2_u8`; `ALL: [Self; 2]`) distinguishing quorum state-read RPC endpoints from archive history recovery endpoints.
//!   - `BaseNumericBoundField` (`BaseNumericBoundFieldAdmissionReturn`; `CallDeadlineMillis`, `MaxRetryAttempts`, `RetryBaseBackoffMillis`, `RetryMaxBackoffMillis`, `GasFeeMultiplierBps`, `MaxPriorityFeePerGasWei`, `MaxFeePerGasWei`, `L1DataFeeBufferBps`, `FeeHistoryBlocks`; `ALL: [Self; 9]`, snake-case spellings, wire codes `1_u8..=9_u8`) typing out-of-range numeric configuration refusals.
//! - Owned validated settings value objects (private fields, zero production `Default` implementations, boundary `try_new` plus infallible typed producers where applicable):
//!   - `HttpsRpcEndpointUrl` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `HttpsRpcEndpointUrlConstructorParams { pub role: BaseEndpointRole, pub url: String }`, `HttpsRpcEndpointUrlReturn = Result<HttpsRpcEndpointUrl, BaseSettingsRefusal>`):
//!     Admits strictly `"https://"` URLs within `MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES` carrying a non-empty ASCII host/authority with zero embedded credentials (`'@'`), zero whitespace or ASCII control characters, zero query (`'?'`), and zero fragment (`'#'`), exposing `const fn role(&self) -> BaseEndpointRole` and `fn as_str(&self) -> &str` (`XA-11@v2`).
//!   - `BaseRpcEndpointList` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `BaseRpcEndpointListConstructorParams { pub endpoints: Vec<HttpsRpcEndpointUrl> }`, `BaseRpcEndpointListReturn = Result<BaseRpcEndpointList, BaseSettingsRefusal>`):
//!     Enforces `MIN_RPC_ENDPOINTS..=MAX_RPC_ENDPOINTS` (`3..=16`), requires every entry to carry `BaseEndpointRole::QuorumRpc`, and refuses duplicate endpoint URLs so one host cannot inflate quorum cardinality, exposing `fn endpoints(&self) -> &[HttpsRpcEndpointUrl]` and `fn quorum_endpoint_count(&self) -> BoundedQuorumEndpointCount` over [`chain_port::declaration`].
//!   - `BaseArchiveEndpointList` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `BaseArchiveEndpointListConstructorParams { pub endpoints: Vec<HttpsRpcEndpointUrl> }`, `BaseArchiveEndpointListReturn = Result<BaseArchiveEndpointList, BaseSettingsRefusal>`):
//!     Enforces `MIN_ARCHIVE_ENDPOINTS..=MAX_ARCHIVE_ENDPOINTS` (`1..=8`), requires every entry to carry `BaseEndpointRole::ArchiveHistory`, and refuses duplicate endpoint URLs, exposing `fn endpoints(&self) -> &[HttpsRpcEndpointUrl]`.
//!   - `BaseRetryAndDeadlineSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `BaseRetryAndDeadlineSettingsConstructorParams { pub call_deadline_millis: u64, pub max_retry_attempts: u8, pub retry_base_backoff_millis: u64, pub retry_max_backoff_millis: u64 }`, `BaseRetryAndDeadlineSettingsReturn = Result<BaseRetryAndDeadlineSettings, BaseSettingsRefusal>`):
//!     Enforces `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`, `max_retry_attempts <= MAX_RETRY_ATTEMPTS`, `MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS`, `MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS`, `retry_base_backoff_millis <= retry_max_backoff_millis`, and (whenever `max_retry_attempts >= 1`) `retry_base_backoff_millis <= call_deadline_millis`, exposing `const fn shipped_defaults() -> Self` and `const fn` getters (`XA-10@v3`).
//!   - `BaseGasOracleSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `BaseGasOracleSettingsConstructorParams { pub gas_fee_multiplier_bps: u32, pub max_priority_fee_per_gas_wei: u128, pub max_fee_per_gas_wei: u128, pub l1_data_fee_buffer_bps: u32, pub fee_history_blocks: u16 }`, `BaseGasOracleSettingsReturn = Result<BaseGasOracleSettings, BaseSettingsRefusal>`):
//!     Enforces all five gas-oracle bounds and `max_priority_fee_per_gas_wei <= max_fee_per_gas_wei`, exposing `const fn shipped_defaults() -> Self` and `const fn` getters.
//!   - `BaseChainAdapterSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`; `BaseChainAdapterSettingsConstructorParams`, `ValidatedBaseChainAdapterSettingsParams`, `BaseChainAdapterSettingsReturn = Result<BaseChainAdapterSettings, BaseSettingsRefusal>`):
//!     - Encapsulates validated private fields `schema_version: BaseSettingsSchemaVersion`, `caip2_chain_id: Eip155Caip2ChainId` (from [`protocol_products::intent_and_voucher_forms`]), `rpc_endpoints: BaseRpcEndpointList`, `archive_endpoints: BaseArchiveEndpointList`, and `contracts: DistinctBaseContractPair` (`registry_contract` and `adapter_registry_contract` `20`-byte `PrincipalIdFormDescriptor::EvmBytes20` addresses via [`chain_port::declaration`] and [`protocol_products::deployment_identity`], `R-14`).
//!     - Also holds `pricing_policy_set: ValidatedBasePricingPolicySet` (from [`chain_port::declaration`] over `BaseCatalogPricingPolicy` from [`chain_port::ledger_views`], `LC-03`), `tls_profile: TlsProfileDescriptor` (`decode_receipt`-validated `0-RTT`-rejecting `XA-11@v2` profile from [`protocol_products::key_commitment`]), `retry_and_deadline: BaseRetryAndDeadlineSettings` (`XA-10@v3`), `gas_oracle: BaseGasOracleSettings`, and `prefer_own_node: bool`.
//!     - Constructed at untrusted boundaries via `BaseChainAdapterSettings::try_new(params: BaseChainAdapterSettingsConstructorParams) -> BaseChainAdapterSettingsReturn` (re-validating `tls_profile.decode_receipt` against `tls_profile.form_descriptor()` so tampered or `0-RTT`-permitting `TlsProfileDescriptor` values cannot bypass admission) and infallibly from validated typed state via `BaseChainAdapterSettings::from_validated(params: ValidatedBaseChainAdapterSettingsParams) -> Self` with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulted or backfilled fields.
//!     - Exposes typed getters alongside `const fn chain_identifier(&self) -> ChainIdentifier` (`ChainIdentifier::Base`), `const fn chain_forms_identifier(&self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`), `const fn word_layout(&self) -> ChainWordLayout` (`ChainWordLayout::EvmWords256`), `fn tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor`, `fn registry_contract(&self) -> &PrincipalId`, `fn adapter_registry_contract(&self) -> &PrincipalId`, `fn admitted_pricing_policies(&self) -> BTreeSet<BaseCatalogPricingPolicy>`, and `fn quorum_endpoint_count(&self) -> BoundedQuorumEndpointCount`.
//! - Primary four-slot pre-fold settings admission entrypoint (`admit_base_chain_settings`, function type alias `AdmitBaseChainSettingsFn`):
//!   - `BaseSettingsAdmissionDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero process-boundary collaborators, guaranteeing zero network, RPC, TLS, filesystem, or clock side effects during settings admission).
//!   - `BaseSettingsAdmissionParams { pub max_document_bytes: usize, pub max_json_depth: usize, pub max_object_keys: usize, pub max_string_bytes: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default`, admitting caller ceilings in `1..=MAX_SETTINGS_*` and exposing `const fn standard_ceilings() -> Self`).
//!   - `BaseSettingsAdmissionPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; closed sum `RawJsonBytes(Vec<u8>)`, `JsonValue(serde_json::Value)`):
//!     `RawJsonBytes` enforces `bytes.len() <= params.max_document_bytes` strictly before `serde_json::from_slice`, while `JsonValue` enforces serialized byte ceiling and structural depth, key-count, and string-length ceilings before field extraction (`XA-01@v2`).
//!   - `admit_base_chain_settings(deps: &BaseSettingsAdmissionDeps, params: BaseSettingsAdmissionParams, payload: BaseSettingsAdmissionPayload) -> BaseSettingsAdmissionReturn` (`Result<BaseChainAdapterSettings, BaseSettingsRefusal>`):
//!     Applies declared shipped defaults for omitted optional keys (`call_deadline_millis`, `max_retry_attempts`, `retry_base_backoff_millis`, `retry_max_backoff_millis`, `gas_oracle`, `prefer_own_node: false`, and `pricing_policy_set: ValidatedBasePricingPolicySet::ZeroPricePublicOnly`) while requiring explicit `schema_version`, `chain_id`, `rpc_endpoints`, `archive_endpoints`, `registry_contract`, `adapter_registry_contract`, and `tls_profile`, and refusing any unknown top-level or nested key.
//! - Distinct pre-fold configuration refusal error `BaseSettingsRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secrets, and zero `From` conversion to `ChainError` or `ServiceDeclarationRefusal`):
//!   - Intake and JSON structure variants: `InvalidAdmissionCeiling { actual: usize, max_allowed: usize }`, `DocumentExceedsMaxBytes { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonSyntax`, `JsonDepthExceedsMaximum { max_depth: usize }`, `JsonObjectKeysExceedMaximum { actual_keys: usize, max_keys: usize }`, `JsonStringExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `ExpectedJsonObjectRoot`, `MissingRequiredSetting { key: BaseSettingKey }`, `UnknownSettingKey`, `InvalidFieldType { key: BaseSettingKey }`, `UnknownIdentifierName { domain: BaseSettingsDomain }`, `UnknownWireCode { domain: BaseSettingsDomain, wire_code: u8 }`, and `UnsupportedSchemaVersion`.
//!   - Endpoint and `XA-11@v2` TLS variants: `InvalidEndpointUrl { role: BaseEndpointRole, byte_length: usize }`, `NonHttpsEndpointScheme { role: BaseEndpointRole }`, `EndpointUrlContainsForbiddenChars { role: BaseEndpointRole }`, `EndpointRoleMismatch { expected_role: BaseEndpointRole, actual_role: BaseEndpointRole }`, `EndpointListLengthOutOfBounds { role: BaseEndpointRole, actual_count: usize, min_count: usize, max_count: usize }`, `DuplicateEndpointUrl { role: BaseEndpointRole }`, and `InvalidTlsProfile(KeyCommitmentError)` (surfaced via `Error::source`).
//!   - `CAIP-2` chain-ID, `R-14` `20`-byte contract, and `LC-03` pricing-policy variants: `InvalidChainId(IntentAndVoucherFormsError)` (surfaced via `Error::source`), `InvalidContractAddressHex { key: BaseSettingKey, byte_length: usize }`, `InvalidPrincipalAddress(DeploymentIdentityError)` (surfaced via `Error::source`), `InvalidContractPair(ChainDeclarationError)` (surfaced via `Error::source`), and `DisallowedBasePricingPolicy`.
//!   - `XA-10@v3` deadline, retry, and gas-oracle variants: `NumericBoundBelowMinimum { field: BaseNumericBoundField, actual: u128, min_allowed: u128 }`, `NumericBoundExceedsMaximum { field: BaseNumericBoundField, actual: u128, max_allowed: u128 }`, `RetryBaseBackoffExceedsMaxBackoff { base_backoff_millis: u64, max_backoff_millis: u64 }`, `RetryBaseBackoffExceedsCallDeadline { base_backoff_millis: u64, call_deadline_millis: u64 }`, and `PriorityFeeExceedsMaxFee { max_priority_fee_per_gas_wei: u128, max_fee_per_gas_wei: u128 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for every owned struct and params struct (`BaseSettingsAdmissionDeps`, `BaseSettingsAdmissionParams`, `HttpsRpcEndpointUrlConstructorParams`, `BaseRpcEndpointListConstructorParams`, `BaseArchiveEndpointListConstructorParams`, `BaseRetryAndDeadlineSettingsConstructorParams`, `BaseGasOracleSettingsConstructorParams`, `BaseChainAdapterSettingsConstructorParams`, `ValidatedBaseChainAdapterSettingsParams`, and real validated instances `build_https_rpc_endpoint_url`, `build_base_rpc_endpoint_list`, `build_base_archive_endpoint_list`, `build_base_retry_and_deadline_settings`, `build_base_gas_oracle_settings`, `build_base_chain_adapter_settings`), plus standalone function mock `mock_admit_base_chain_settings` (`AdmitBaseChainSettingsFn`).
//!   - Named `proptest` strategy aliases (`BoxedStrategy<...>`) for valid settings (`arb_valid_base_chain_adapter_settings`, `arb_valid_base_settings_json_bytes`) and shrinking malformed-settings generators (`arb_malformed_base_settings_json_bytes`, `arb_malformed_base_settings_json_value`) exercising oversized documents, deep JSON nesting, excess keys, oversized strings, malformed syntax, unknown keys, non-HTTPS/credentialed/duplicate endpoints, `0-RTT`-permitting and classical-ECDHE TLS profiles, malformed/zero/identical `20`-byte contract addresses, disallowed confidential pricing policies, and out-of-range deadline/backoff/gas-oracle values.
//!   - Persisted fuzz regression fixture `BaseSettingsFuzzRegressionCase { pub raw_input: Vec<u8> }` (`BaseSettingsFuzzRegressionCaseOverrides`, `build_base_settings_fuzz_regression_case`) replayed by unit tests alongside coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` seeded from `arb_malformed_base_settings_json_bytes` (`XA-01@v2`).
//!
//! Branches (closed-set identifier `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `ALL` ordering across `BaseSettingsDomain`, `BaseSettingsSchemaVersion`, `BaseSettingKey`, `BaseEndpointRole`, and `BaseNumericBoundField`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `BaseSettingsDomain`, `BaseSettingsSchemaVersion`, `BaseSettingKey`, `BaseEndpointRole`, or `BaseNumericBoundField` is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=N_u8` (`0_u8` reserved outside `ALL`). Dependency: none. Outcome: returns the exact static spelling or nonzero `u8` wire code matching strictly ascending `ALL` and derived `Ord` order.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary text `name: &str` matches a canonical spelling in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `name` to its unique typed identifier variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<&str>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary text `name: &str` matches no canonical spelling in the target identifier's `ALL` slice (including empty, uppercase, padded, or unknown spellings). Decision: fails closed at the text intake boundary with the target `BaseSettingsDomain`. Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::UnknownIdentifierName { domain })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: `wire_code: u8` matches a declared nonzero code in `1_u8..=N_u8` for the target closed set. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<u8>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `wire_code == 0_u8` or `wire_code > N_u8` for the target closed set. Decision: fails closed on reserved zero or out-of-range wire code. Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`HttpsRpcEndpointUrl::try_new`, `BaseRpcEndpointList::try_new`, and `BaseArchiveEndpointList::try_new`):
//! - `BRANCH-ENDPOINT-URL-LENGTH-OUT-OF-BOUNDS`: Condition: `params.url.len() < MIN_ENDPOINT_URL_BYTES` or `params.url.len() > MAX_ENDPOINT_URL_BYTES`. Decision: refuses empty, truncated, or oversized endpoint URL ahead of scheme parsing (`XA-01@v2`). Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::InvalidEndpointUrl { role: params.role, byte_length: params.url.len() })`.
//! - `BRANCH-ENDPOINT-URL-NON-HTTPS-REFUSAL`: Condition: `params.url` length lies within `MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES` and `!params.url.starts_with("https://")`. Decision: enforces HTTPS-only transport posture so plaintext HTTP or non-HTTPS schemes cannot bypass `XA-11@v2` TLS 1.3. Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::NonHttpsEndpointScheme { role: params.role })`.
//! - `BRANCH-ENDPOINT-URL-FORBIDDEN-CHARS-OR-AUTHORITY-REFUSAL`: Condition: `params.url` starts with `"https://"` and its authority/path contains `'@'` (embedded credentials), `'?'` (query), `'#'` (fragment), whitespace, non-ASCII or ASCII control bytes, or an empty host segment immediately after `"https://"`. Decision: refuses credential-bearing, malformed, or ambiguous endpoint URLs (`XA-01@v2`, `XA-11@v2`). Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::EndpointUrlContainsForbiddenChars { role: params.role })` or `Err(BaseSettingsRefusal::InvalidEndpointUrl { role: params.role, byte_length: params.url.len() })`.
//! - `BRANCH-ENDPOINT-URL-VALID`: Condition: `params.url` starts with `"https://"`, lies within `MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES`, has a non-empty ASCII host segment, and contains zero forbidden characters. Decision: constructs validated `HttpsRpcEndpointUrl`. Dependency: none. Outcome: returns `Ok(HttpsRpcEndpointUrl)`.
//! - `BRANCH-ENDPOINT-LIST-COUNT-OUT-OF-BOUNDS`: Condition: `params.endpoints.len()` lies outside `MIN_RPC_ENDPOINTS..=MAX_RPC_ENDPOINTS` (`3..=16`) for `BaseRpcEndpointList` or outside `MIN_ARCHIVE_ENDPOINTS..=MAX_ARCHIVE_ENDPOINTS` (`1..=8`) for `BaseArchiveEndpointList`. Decision: enforces quorum floor and pre-allocation upper bound ahead of role or uniqueness checks. Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::EndpointListLengthOutOfBounds { role, actual_count, min_count, max_count })`.
//! - `BRANCH-ENDPOINT-LIST-ROLE-MISMATCH`: Condition: endpoint count is within bounds and any element carries a `BaseEndpointRole` other than the list's required role (`QuorumRpc` vs `ArchiveHistory`). Decision: refuses cross-role endpoint injection. Dependency: `HttpsRpcEndpointUrl::role`. Outcome: returns `Err(BaseSettingsRefusal::EndpointRoleMismatch { expected_role, actual_role })`.
//! - `BRANCH-ENDPOINT-LIST-DUPLICATE-URL`: Condition: endpoint count and roles validate and two entries share identical `as_str()` URLs. Decision: inserts each URL into a `BTreeSet<&str>` and fails closed on collision so duplicated endpoints cannot spoof quorum multiplicity. Dependency: `HttpsRpcEndpointUrl::as_str`. Outcome: returns `Err(BaseSettingsRefusal::DuplicateEndpointUrl { role })`.
//! - `BRANCH-ENDPOINT-LIST-VALID`: Condition: endpoint count lies within bounds, every entry matches the list's required role, and all URLs are pairwise distinct. Decision: wraps the validated endpoint vector and (for `BaseRpcEndpointList`) binds `BoundedQuorumEndpointCount` over [`chain_port::declaration`]. Dependency: `BoundedQuorumEndpointCount::try_new` from [`chain_port::declaration`] (on `BaseRpcEndpointList`). Outcome: returns `Ok(BaseRpcEndpointList)` or `Ok(BaseArchiveEndpointList)`.
//!
//! Branches (`BaseRetryAndDeadlineSettings::try_new`, `BaseRetryAndDeadlineSettings::shipped_defaults`, `BaseGasOracleSettings::try_new`, and `BaseGasOracleSettings::shipped_defaults`):
//! - `BRANCH-RETRY-DEADLINE-BOUND-REFUSAL`: Condition: `call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`, `max_retry_attempts > MAX_RETRY_ATTEMPTS`, `retry_base_backoff_millis` lies outside `MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS`, or `retry_max_backoff_millis` lies outside `MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS`. Decision: refuses out-of-range timing or attempt parameter with exact `BaseNumericBoundField` metadata (`XA-10@v3`). Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::NumericBoundBelowMinimum { .. })` or `Err(BaseSettingsRefusal::NumericBoundExceedsMaximum { .. })`.
//! - `BRANCH-RETRY-BACKOFF-RELATION-REFUSAL`: Condition: all four timing fields lie within their individual ranges and either `retry_base_backoff_millis > retry_max_backoff_millis` or (`max_retry_attempts >= 1` and `retry_base_backoff_millis > call_deadline_millis`). Decision: enforces monotonic backoff envelope and guarantees the initial retry wait fits inside the call deadline (`XA-10@v3`). Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::RetryBaseBackoffExceedsMaxBackoff { .. })` or `Err(BaseSettingsRefusal::RetryBaseBackoffExceedsCallDeadline { .. })`.
//! - `BRANCH-RETRY-DEADLINE-VALID`: Condition: all four fields lie within declared bounds and satisfy `retry_base_backoff_millis <= retry_max_backoff_millis` and (`max_retry_attempts == 0 || retry_base_backoff_millis <= call_deadline_millis`), or `BaseRetryAndDeadlineSettings::shipped_defaults()` is called. Decision: constructs validated `BaseRetryAndDeadlineSettings` (`XA-10@v3`). Dependency: none. Outcome: returns `Ok(BaseRetryAndDeadlineSettings)` (or `BaseRetryAndDeadlineSettings` from `shipped_defaults()`).
//! - `BRANCH-GAS-ORACLE-BOUND-REFUSAL`: Condition: any of `gas_fee_multiplier_bps`, `max_priority_fee_per_gas_wei`, `max_fee_per_gas_wei`, `l1_data_fee_buffer_bps`, or `fee_history_blocks` lies outside its declared `[MIN_*, MAX_*]` interval. Decision: refuses out-of-range gas-oracle setting with exact `BaseNumericBoundField` metadata. Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::NumericBoundBelowMinimum { .. })` or `Err(BaseSettingsRefusal::NumericBoundExceedsMaximum { .. })`.
//! - `BRANCH-GAS-ORACLE-PRIORITY-EXCEEDS-MAX-FEE`: Condition: all five gas-oracle fields lie within individual bounds and `max_priority_fee_per_gas_wei > max_fee_per_gas_wei`. Decision: enforces EIP-1559 invariant that priority tip never exceeds max fee per gas. Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::PriorityFeeExceedsMaxFee { max_priority_fee_per_gas_wei, max_fee_per_gas_wei })`.
//! - `BRANCH-GAS-ORACLE-VALID`: Condition: all five fields lie within declared bounds and `max_priority_fee_per_gas_wei <= max_fee_per_gas_wei`, or `BaseGasOracleSettings::shipped_defaults()` is called. Decision: constructs validated `BaseGasOracleSettings`. Dependency: none. Outcome: returns `Ok(BaseGasOracleSettings)` (or `BaseGasOracleSettings` from `shipped_defaults()`).
//!
//! Branches (`BaseChainAdapterSettings::try_new` and `BaseChainAdapterSettings::from_validated`):
//! - `BRANCH-ADAPTER-SETTINGS-TLS-RECEIPT-REFUSAL`: Condition: `params.tls_profile.decode_receipt(TlsProfileDescriptorReceiptParams { accepted_form: params.tls_profile.form_descriptor() })` fails (tampered, `0-RTT`-enabled, classical-ECDHE, `KyberDraft`, or non-`0x11ED` primary TLS profile). Decision: verifies the `TlsProfileDescriptor` receipt ahead of constructing `BaseChainAdapterSettings` (`XA-11@v2`). Dependency: `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`]. Outcome: returns `Err(BaseSettingsRefusal::InvalidTlsProfile(error))` preserving `KeyCommitmentError` unchanged.
//! - `BRANCH-ADAPTER-SETTINGS-TRY-NEW-VALID`: Condition: `params.tls_profile.decode_receipt(...)` succeeds and all typed validated components (`schema_version`, `caip2_chain_id`, `rpc_endpoints`, `archive_endpoints`, `contracts`, `pricing_policy_set`, `retry_and_deadline`, `gas_oracle`, `prefer_own_node`) are supplied. Decision: delegates to `BaseChainAdapterSettings::from_validated`. Dependency: `TlsProfileDescriptor::decode_receipt` and `BaseChainAdapterSettings::from_validated`. Outcome: returns `Ok(BaseChainAdapterSettings)`.
//! - `BRANCH-ADAPTER-SETTINGS-FROM-VALIDATED`: Condition: caller supplies `ValidatedBaseChainAdapterSettingsParams` holding already-validated typed components. Decision: constructs `BaseChainAdapterSettings` by direct field move with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulted or backfilled fields. Dependency: none. Outcome: returns `BaseChainAdapterSettings` exposing `ChainIdentifier::Base`, `ChainFormsIdentifier::Evm`, and `ChainWordLayout::EvmWords256`.
//!
//! Branches (`admit_base_chain_settings`):
//! - `BRANCH-ADMIT-INVALID-CEILING-PARAMS`: Condition: any field of `params` (`max_document_bytes`, `max_json_depth`, `max_object_keys`, `max_string_bytes`) is `0` or exceeds its corresponding hard ceiling (`MAX_SETTINGS_DOCUMENT_BYTES`, `MAX_SETTINGS_JSON_DEPTH`, `MAX_SETTINGS_OBJECT_KEYS`, `MAX_SETTINGS_STRING_BYTES`). Decision: refuses invalid admission ceiling configuration ahead of touching `payload` (`XA-01@v2`). Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::InvalidAdmissionCeiling { actual, max_allowed })`.
//! - `BRANCH-ADMIT-RAW-BYTES-OVERSIZED-OR-MALFORMED`: Condition: `payload` is `BaseSettingsAdmissionPayload::RawJsonBytes(bytes)` and either `bytes.len() > params.max_document_bytes` or `serde_json::from_slice::<serde_json::Value>(&bytes)` fails. Decision: enforces the pre-parse byte ceiling strictly before JSON deserialization and rejects malformed JSON syntax without panicking (`XA-01@v2`). Dependency: `serde_json::from_slice`. Outcome: returns `Err(BaseSettingsRefusal::DocumentExceedsMaxBytes { actual_bytes, max_bytes })` or `Err(BaseSettingsRefusal::MalformedJsonSyntax)`.
//! - `BRANCH-ADMIT-VALUE-LIMITS-OR-NON-OBJECT-ROOT`: Condition: the JSON value's serialized byte length exceeds `params.max_document_bytes`, its nesting depth exceeds `params.max_json_depth`, any object contains more than `params.max_object_keys` keys, any string exceeds `params.max_string_bytes`, or the root JSON value is not a JSON object. Decision: iterative structural walk enforces depth, key-count, and string-length ceilings before field extraction and requires a JSON object root (`XA-01@v2`). Dependency: none. Outcome: returns `Err(BaseSettingsRefusal::DocumentExceedsMaxBytes { .. })`, `Err(BaseSettingsRefusal::JsonDepthExceedsMaximum { .. })`, `Err(BaseSettingsRefusal::JsonObjectKeysExceedMaximum { .. })`, `Err(BaseSettingsRefusal::JsonStringExceedsMaximum { .. })`, or `Err(BaseSettingsRefusal::ExpectedJsonObjectRoot)`.
//! - `BRANCH-ADMIT-UNKNOWN-OR-MISSING-KEY`: Condition: the root object contains a key failing `BaseSettingKey::try_from_name` (or a nested object such as `gas_oracle` or `tls_profile` contains an unrecognized key), or any required top-level key (`schema_version`, `chain_id`, `rpc_endpoints`, `archive_endpoints`, `registry_contract`, `adapter_registry_contract`, `tls_profile`) is absent. Decision: fails closed on unknown keys and missing required settings without silent fallback (`XA-01@v2`). Dependency: `BaseSettingKey::try_from_name`. Outcome: returns `Err(BaseSettingsRefusal::UnknownSettingKey)` or `Err(BaseSettingsRefusal::MissingRequiredSetting { key })`.
//! - `BRANCH-ADMIT-SCHEMA-VERSION-OR-FIELD-TYPE-REFUSAL`: Condition: `schema_version` is not a string matching `BaseSettingsSchemaVersion::V1`, or any present setting carries a JSON value type incompatible with its declared field schema (such as non-integer `chain_id`, non-array endpoint list, non-string hex address, or non-boolean `prefer_own_node`). Decision: validates `BaseSettingsSchemaVersion::try_from_name` and checks exact JSON value variants before domain construction (`XA-01@v2`). Dependency: `BaseSettingsSchemaVersion::try_from_name`. Outcome: returns `Err(BaseSettingsRefusal::UnsupportedSchemaVersion)` or `Err(BaseSettingsRefusal::InvalidFieldType { key })`.
//! - `BRANCH-ADMIT-CHAIN-ID-OR-CONTRACTS-REFUSAL`:
//!   Condition: `chain_id` fails `Eip155Caip2ChainId::try_new` (`chain_id == 0`), `registry_contract` or `adapter_registry_contract` is not a `42`-character `"0x"`-prefixed lowercase/checksummed `20`-byte hex address, either decoded `20`-byte array fails `PrincipalId::try_new` under `PrincipalIdFormDescriptor::EvmBytes20` (all-zero address), or the pair fails `DistinctBaseContractPair::try_new` (identical `Registry` and `AdapterRegistry` addresses).
//!   Decision: enforces `CAIP-2` `eip155` identity and distinct non-zero `20`-byte `Registry`/`AdapterRegistry` addresses (`R-14`).
//!   Dependency: `Eip155Caip2ChainId::try_new` from [`protocol_products::intent_and_voucher_forms`], `PrincipalId::try_new` from [`protocol_products::deployment_identity`], and `DistinctBaseContractPair::try_new` from [`chain_port::declaration`].
//!   Outcome: returns `Err(BaseSettingsRefusal::InvalidChainId(_))`, `Err(BaseSettingsRefusal::InvalidContractAddressHex { .. })`, `Err(BaseSettingsRefusal::InvalidPrincipalAddress(_))`, or `Err(BaseSettingsRefusal::InvalidContractPair(_))`.
//! - `BRANCH-ADMIT-PRICING-POLICY-REFUSAL`: Condition: `pricing_policy_set` is present and fails admission into `ValidatedBasePricingPolicySet` (`"zero_price_public_only"` or `"with_project_dogfood_flow_proof"`), such as naming confidential paid catalogs or an unrecognized policy spelling on Stage-1 `Base`. Decision: restricts Stage-1 `Base` strictly to `$0.00` public-plaintext or public dogfood flow-proof policies (`LC-03`). Dependency: `ValidatedBasePricingPolicySet::name` from [`chain_port::declaration`]. Outcome: returns `Err(BaseSettingsRefusal::DisallowedBasePricingPolicy)`.
//! - `BRANCH-ADMIT-ENDPOINTS-OR-TLS-REFUSAL`: Condition: `rpc_endpoints` fails `BaseRpcEndpointList::try_new`, `archive_endpoints` fails `BaseArchiveEndpointList::try_new`, or `tls_profile` fails `TlsProfileDescriptor::try_new` (including `zero_rtt_early_data_enabled == true`, classical-only ECDHE, `KyberDraft`, non-`0x11ED` primary group, disabled `FIPS 203` `ek` check, disabled hedged RNG, or invalid pinned `ML-DSA-87` commitment). Decision: enforces HTTPS-only distinct endpoint lists and `0-RTT`-rejecting `XA-11@v2` TLS 1.3 profiles ahead of adapter construction. Dependency: `HttpsRpcEndpointUrl::try_new`, `BaseRpcEndpointList::try_new`, `BaseArchiveEndpointList::try_new`, and `TlsProfileDescriptor::try_new` from [`protocol_products::key_commitment`]. Outcome: returns `Err(BaseSettingsRefusal)` naming the endpoint or `InvalidTlsProfile(KeyCommitmentError)` refusal.
//! - `BRANCH-ADMIT-RETRY-OR-GAS-ORACLE-REFUSAL`: Condition: merged optional/defaulted deadline and retry settings fail `BaseRetryAndDeadlineSettings::try_new`, or merged optional/defaulted `gas_oracle` settings fail `BaseGasOracleSettings::try_new`. Decision: enforces `XA-10@v3` backoff/deadline envelopes and OP-Stack gas-oracle ceilings. Dependency: `BaseRetryAndDeadlineSettings::try_new` and `BaseGasOracleSettings::try_new`. Outcome: returns `Err(BaseSettingsRefusal)` naming the violated numeric bound or ordering invariant.
//! - `BRANCH-ADMIT-SUCCESS`: Condition: pre-parse ceilings, JSON object schema, `BaseSettingsSchemaVersion::V1`, `Eip155Caip2ChainId`, distinct `20`-byte `Registry`/`AdapterRegistry` addresses, Stage-1 `Base` pricing-policy set, HTTPS-only distinct RPC/archive endpoint lists, `0-RTT`-rejecting `XA-11@v2` `TlsProfileDescriptor`, `XA-10@v3` retry/deadline bounds, and gas-oracle bounds all validate. Decision: assembles `BaseChainAdapterSettings` via `BaseChainAdapterSettings::from_validated` with zero network, RPC, TLS, filesystem, or clock side effects. Dependency: `BaseChainAdapterSettings::from_validated`. Outcome: returns `Ok(BaseChainAdapterSettings)`.

mod admit;
mod admit_nested;
mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_admit_domain;
#[cfg(test)]
mod test_proptest;
#[cfg(test)]
mod test_values;
mod values;

pub use self::interface::{
    AdmitBaseChainSettingsFn, BASE_MAINNET_CHAIN_ID, BASE_SEPOLIA_CHAIN_ID,
    BaseArchiveEndpointList, BaseArchiveEndpointListConstructorParams,
    BaseArchiveEndpointListReturn, BaseChainAdapterSettings,
    BaseChainAdapterSettingsConstructorParams, BaseChainAdapterSettingsReturn, BaseEndpointRole,
    BaseEndpointRoleAdmissionReturn, BaseGasOracleSettings, BaseGasOracleSettingsConstructorParams,
    BaseGasOracleSettingsReturn, BaseNumericBoundField, BaseNumericBoundFieldAdmissionReturn,
    BaseRetryAndDeadlineSettings, BaseRetryAndDeadlineSettingsConstructorParams,
    BaseRetryAndDeadlineSettingsReturn, BaseRpcEndpointList, BaseRpcEndpointListConstructorParams,
    BaseRpcEndpointListReturn, BaseSettingKey, BaseSettingKeyAdmissionReturn,
    BaseSettingsAdmissionDeps, BaseSettingsAdmissionParams, BaseSettingsAdmissionPayload,
    BaseSettingsAdmissionReturn, BaseSettingsDomain, BaseSettingsDomainAdmissionReturn,
    BaseSettingsRefusal, BaseSettingsSchemaVersion, BaseSettingsSchemaVersionAdmissionReturn,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_FEE_HISTORY_BLOCKS, DEFAULT_GAS_FEE_MULTIPLIER_BPS,
    DEFAULT_L1_DATA_FEE_BUFFER_BPS, DEFAULT_MAX_FEE_PER_GAS_WEI, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_PRIORITY_FEE_WEI, DEFAULT_RETRY_BASE_BACKOFF_MILLIS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
    HttpsRpcEndpointUrl, HttpsRpcEndpointUrlConstructorParams, HttpsRpcEndpointUrlReturn,
    MAX_ARCHIVE_ENDPOINTS, MAX_CALL_DEADLINE_MILLIS, MAX_ENDPOINT_URL_BYTES,
    MAX_FEE_HISTORY_BLOCKS, MAX_GAS_FEE_MULTIPLIER_BPS, MAX_L1_DATA_FEE_BUFFER_BPS,
    MAX_MAX_FEE_PER_GAS_WEI, MAX_PRIORITY_FEE_WEI, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_RPC_ENDPOINTS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MIN_ARCHIVE_ENDPOINTS, MIN_CALL_DEADLINE_MILLIS,
    MIN_ENDPOINT_URL_BYTES, MIN_FEE_HISTORY_BLOCKS, MIN_GAS_FEE_MULTIPLIER_BPS,
    MIN_L1_DATA_FEE_BUFFER_BPS, MIN_MAX_FEE_PER_GAS_WEI, MIN_PRIORITY_FEE_WEI,
    MIN_RETRY_BASE_BACKOFF_MILLIS, MIN_RETRY_MAX_BACKOFF_MILLIS, MIN_RPC_ENDPOINTS,
    ValidatedBaseChainAdapterSettingsParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    BaseChainAdapterSettingsStrategy, BaseSettingsFuzzRegressionCase,
    BaseSettingsJsonBytesStrategy, BaseSettingsJsonValueStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BaseArchiveEndpointListConstructorParamsOverrides,
    BaseChainAdapterSettingsConstructorParamsOverrides, BaseChainAdapterSettingsOverrides,
    BaseGasOracleSettingsConstructorParamsOverrides,
    BaseRetryAndDeadlineSettingsConstructorParamsOverrides,
    BaseRpcEndpointListConstructorParamsOverrides, BaseSettingsAdmissionDepsOverrides,
    BaseSettingsAdmissionParamsOverrides, BaseSettingsFuzzRegressionCaseOverrides,
    HttpsRpcEndpointUrlConstructorParamsOverrides,
    ValidatedBaseChainAdapterSettingsParamsOverrides, base_settings_fuzz_regression_cases,
    build_base_archive_endpoint_list, build_base_archive_endpoint_list_constructor_params,
    build_base_chain_adapter_settings, build_base_chain_adapter_settings_constructor_params,
    build_base_gas_oracle_settings, build_base_gas_oracle_settings_constructor_params,
    build_base_retry_and_deadline_settings,
    build_base_retry_and_deadline_settings_constructor_params, build_base_rpc_endpoint_list,
    build_base_rpc_endpoint_list_constructor_params, build_base_settings_admission_deps,
    build_base_settings_admission_params, build_base_settings_fuzz_regression_case,
    build_https_rpc_endpoint_url, build_https_rpc_endpoint_url_constructor_params,
    build_validated_base_chain_adapter_settings_params, mock_admit_base_chain_settings,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_malformed_base_settings_json_bytes, arb_malformed_base_settings_json_value,
    arb_valid_base_chain_adapter_settings, arb_valid_base_settings_json_bytes,
};

/// Pure pre-fold settings admission narrowing untrusted raw JSON bytes or `serde_json::Value` into [`BaseChainAdapterSettings`] (`XA-01@v2`, `LC-03`, `XA-10@v3`, `XA-11@v2`, `R-14`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, LC-03, XA-10@v3, XA-11@v2, R-14, BRANCH-ADMIT-SUCCESS
/// // Contract: admit_base_chain_settings admits bounded Stage-1 Base JSON settings and applies declared shipped defaults for omitted optional fields.
/// // Arrange: fieldless deps, standard pre-parse ceilings, and a minimal valid Base JSON document.
/// // Act: invoke admit_base_chain_settings over BaseSettingsAdmissionPayload::JsonValue.
/// // Assert: returns Ok(BaseChainAdapterSettings) with ChainIdentifier::Base, V1 schema, Base mainnet chain ID, and shipped defaults.
/// use adapter_chain_base::settings::{
///     BASE_MAINNET_CHAIN_ID, BaseSettingsAdmissionDeps, BaseSettingsAdmissionParams,
///     BaseSettingsAdmissionPayload, BaseSettingsSchemaVersion, DEFAULT_CALL_DEADLINE_MILLIS,
///     admit_base_chain_settings,
/// };
/// use chain_port::ledger_views::ChainIdentifier;
/// use serde_json::json;
///
/// {
///     // Arrange
///     let deps = BaseSettingsAdmissionDeps {};
///     let params = BaseSettingsAdmissionParams::standard_ceilings();
///     let payload = BaseSettingsAdmissionPayload::JsonValue(json!({
///         "schema_version": "v1",
///         "chain_id": BASE_MAINNET_CHAIN_ID,
///         "rpc_endpoints": [
///             "https://base-rpc-1.example.invalid",
///             "https://base-rpc-2.example.invalid",
///             "https://base-rpc-3.example.invalid"
///         ],
///         "archive_endpoints": [
///             "https://base-archive-1.example.invalid"
///         ],
///         "registry_contract": "0x1111111111111111111111111111111111111111",
///         "adapter_registry_contract": "0x2222222222222222222222222222222222222222",
///         "tls_profile": {
///             "form": "tls_profile_webpki_browser_endpoint",
///             "primary_group": "secp384r1_mlkem1024",
///             "fallback_floor_group": "x25519_mlkem768",
///             "cipher_suite": "tls_aes_256_gcm_sha384",
///             "peer_authentication_mode": "webpki_hybrid_chain",
///             "classical_only_ecdhe_enabled": false,
///             "kyber_draft_enabled": false,
///             "fips203_ek_validation_required": true,
///             "hedged_encapsulation_rng_required": true,
///             "zero_rtt_early_data_enabled": false
///         }
///     }));
///
///     // Act
///     let settings = admit_base_chain_settings(&deps, params, payload)
///         .expect("valid Stage-1 Base settings JSON must admit");
///
///     // Assert
///     assert_eq!(settings.chain_identifier(), ChainIdentifier::Base);
///     assert_eq!(settings.schema_version(), BaseSettingsSchemaVersion::V1);
///     assert_eq!(settings.caip2_chain_id().chain_id(), BASE_MAINNET_CHAIN_ID);
///     assert_eq!(
///         settings.retry_and_deadline().call_deadline_millis(),
///         DEFAULT_CALL_DEADLINE_MILLIS
///     );
/// } // doctest_admit_base_chain_settings
/// ```
pub fn admit_base_chain_settings(
    deps: &BaseSettingsAdmissionDeps,
    params: BaseSettingsAdmissionParams,
    payload: BaseSettingsAdmissionPayload,
) -> BaseSettingsAdmissionReturn {
    let BaseSettingsAdmissionDeps {} = *deps;
    admit::admit_base_chain_settings_impl(params, payload)
}
