//! Zero-setting configuration admission refusing extra configuration keys for the Category 5 `[MP12]` `Module-LWE` `C12-MP` member over [`kem_port::declaration`].
//!
//! This leaf folder of `concrete-kem-c12-mp-cat5` carries zero process-boundary, algebraic-capability, or sibling-folder dependencies and cross-references solely [`kem_port::declaration`].
//! All algebraic, geometric, scope, and collaborator properties of `KemIdentifier::C12MpCat5` — cyclotomic ring `R_p = Z_p[X]/(X^{256}+1)` (`p ≡ 5 mod 8`), discrete Gaussian widths, `[MP12]` gadget-trapdoor parameters, `IdentityScope::Asset`, supply-independent `O(1)` capsule geometry, unbounded-hop `reissue`, and fixed inner `entropy-port`, `hashing-port`, and `kdf-port` selections — are fixed by the member's cryptographic specification and static declaration (`CR-08`), and the member performs zero process-boundary calls requiring deadlines or retry bounds.
//! Exposing zero runtime-tunable settings prevents configuration documents from weakening lattice security margins, while refusing non-object documents and unexpected keys fails closed during pre-fold configuration intake with a distinct configuration-refusal error separate from composition refusals, service-declaration refusals, and runtime family or member errors.
//!
//! Requirements:
//! - `CR-08`
//!
//! Architectural surface and owned symbols (with zero production `Default` derives and zero shared prefix or suffix across every enum's variants):
//! - Member-binding and diagnostic-bound constants:
//!   - `C12_MP_CAT5_MEMBER_IDENTIFIER: KemIdentifier = KemIdentifier::C12MpCat5` over [`kem_port::declaration`];
//!   - `C12_MP_CAT5_DECLARED_SETTING_COUNT: usize = 0`;
//!   - `MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS: usize = 16`, bounding the diagnostic `BTreeSet<String>` of unexpected key names retained on `C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys` when an untrusted JSON object carries arbitrarily many keys while `unexpected_key_count` preserves the exact total count.
//! - Closed domain and JSON value-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in declared and strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved outside `ALL` and refused so zero-initialized bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`):
//!   - `C12MpCat5SettingsDomain` (`C12MpCat5SettingsDomainAdmissionReturn = Result<C12MpCat5SettingsDomain, C12MpCat5SettingsConfigurationError>`; `Domain`, `JsonValueKind`, spellings `"domain"`, `"json_value_kind"`, wire codes `1_u8..=2_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `C12MpCat5SettingsJsonValueKind` (`C12MpCat5SettingsJsonValueKindAdmissionReturn = Result<C12MpCat5SettingsJsonValueKind, C12MpCat5SettingsConfigurationError>`; `Null`, `Bool`, `Number`, `Text`, `Array`, `Object`, spellings `"null"`, `"bool"`, `"number"`, `"text"`, `"array"`, `"object"`, wire codes `1_u8..=6_u8`), also exposing total classifier `const fn from_json_value(value: &serde_json::Value) -> Self`.
//! - Validated zero-setting configuration value and boundary constructor:
//!   - `C12MpCat5SettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub expected_member: KemIdentifier, pub raw_document: serde_json::Value }`) over `KemIdentifier` from [`kem_port::declaration`].
//!   - `C12MpCat5Settings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), keeping its validated `member: KemIdentifier` field (`KemIdentifier::C12MpCat5`) private behind sole boundary constructor `C12MpCat5Settings::try_new(params: C12MpCat5SettingsConstructorParams) -> C12MpCat5SettingsConstructReturn` (`Result<C12MpCat5Settings, C12MpCat5SettingsConfigurationError>`) so no production caller can construct `C12MpCat5Settings` without passing an untrusted settings document through zero-setting admission, and exposing `const fn member_identifier(&self) -> KemIdentifier`, `const fn declared_setting_count(&self) -> usize`, and `fn to_canonical_json_object(&self) -> serde_json::Value`.
//! - Standalone validating settings-admission signature and entrypoint:
//!   - `AdmitC12MpCat5SettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{}` holding zero collaborator handles because zero-setting admission runs purely in-process).
//!   - `AdmitC12MpCat5SettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub expected_member: KemIdentifier }`) over `KemIdentifier` from [`kem_port::declaration`].
//!   - `AdmitC12MpCat5SettingsSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub settings: C12MpCat5Settings }`), `AdmitC12MpCat5SettingsErrorReturn` (`C12MpCat5SettingsConfigurationError`), `AdmitC12MpCat5SettingsReturn` (`Result<AdmitC12MpCat5SettingsSuccessReturn, AdmitC12MpCat5SettingsErrorReturn>`), `AdmitC12MpCat5SettingsFn` (`fn(&AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsParams, serde_json::Value) -> AdmitC12MpCat5SettingsReturn`), and `admit_c12_mp_cat5_settings(deps: &AdmitC12MpCat5SettingsDeps, params: AdmitC12MpCat5SettingsParams, payload: serde_json::Value) -> AdmitC12MpCat5SettingsReturn`.
//! - Secret-free distinct pre-fold configuration-refusal error `C12MpCat5SettingsConfigurationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero untrusted JSON field values):
//!   - `UnknownIdentifierName { domain: C12MpCat5SettingsDomain, unrecognized_name: String }`;
//!   - `UnknownWireCode { domain: C12MpCat5SettingsDomain, wire_code: u8 }`;
//!   - `MemberIdentifierMismatch { expected: KemIdentifier, actual: KemIdentifier }`;
//!   - `NonObjectDocument { member: KemIdentifier, expected_kind: C12MpCat5SettingsJsonValueKind, actual_kind: C12MpCat5SettingsJsonValueKind }`;
//!   - `UnexpectedConfigurationKeys { member: KemIdentifier, unexpected_key_count: usize, reported_keys: BTreeSet<String> }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*` builders (`C12MpCat5SettingsConstructorParamsOverrides`, `build_c12_mp_cat5_settings_constructor_params`, `build_c12_mp_cat5_settings` taking `C12MpCat5SettingsConstructorParamsOverrides`, `AdmitC12MpCat5SettingsDepsOverrides`, `build_admit_c12_mp_cat5_settings_deps`, `AdmitC12MpCat5SettingsParamsOverrides`, `build_admit_c12_mp_cat5_settings_params`, `AdmitC12MpCat5SettingsSuccessReturnOverrides`, `build_admit_c12_mp_cat5_settings_success_return`), untrusted-document constructor-params invalidator (`C12MpCat5SettingsConstructorParamsCorruptions`, `invalidate_c12_mp_cat5_settings_constructor_params`), seeded `proptest` malformed settings-document generator (`malformed_c12_mp_cat5_settings_document_strategy` seeding `fuzz/fuzz_targets/settings.rs`), and standalone function mock (`mock_admit_c12_mp_cat5_settings`).
//!
//! Branches (`C12MpCat5SettingsDomain::name`, `C12MpCat5SettingsJsonValueKind::name`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of `C12MpCat5SettingsDomain` (`Domain`, `JsonValueKind`) or `C12MpCat5SettingsJsonValueKind` (`Null`, `Bool`, `Number`, `Text`, `Array`, `Object`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"domain"`, `"json_value_kind"`; `"null"`, `"bool"`, `"number"`, `"text"`, `"array"`, `"object"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`C12MpCat5SettingsDomain::try_from_name`, `C12MpCat5SettingsJsonValueKind::try_from_name`, and `TryFrom<&str>`):
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan over `ALL` locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and refuses the unrecognized boundary text under the target enum's `C12MpCat5SettingsDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`C12MpCat5SettingsDomain::wire_code`, `C12MpCat5SettingsJsonValueKind::wire_code`):
//! - `BRANCH-SETTINGS-IDENTIFIER-WIRE-CODE`:
//!   Condition: any closed variant of `C12MpCat5SettingsDomain` or `C12MpCat5SettingsJsonValueKind` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`1_u8..=2_u8` on `C12MpCat5SettingsDomain`, `1_u8..=6_u8` on `C12MpCat5SettingsJsonValueKind`, reserving `0_u8` outside `ALL`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`C12MpCat5SettingsDomain::try_from_wire_code`, `C12MpCat5SettingsJsonValueKind::try_from_wire_code`, and `TryFrom<u8>`):
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison over `ALL` selects the owning identifier variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code admission fails closed under the target enum's `C12MpCat5SettingsDomain`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`C12MpCat5SettingsJsonValueKind::from_json_value`):
//! - `BRANCH-JSON-VALUE-KIND-CLASSIFY`:
//!   Condition: any `&serde_json::Value` (`Null`, `Bool`, `Number`, `String`, `Array`, or `Object`) is inspected via `from_json_value(value)`.
//!   Decision: exhaustive `match` over all `serde_json::Value` variants maps `Value::Null` onto `Null`, `Value::Bool(_)` onto `Bool`, `Value::Number(_)` onto `Number`, `Value::String(_)` onto `Text`, `Value::Array(_)` onto `Array`, and `Value::Object(_)` onto `Object` without inspecting or copying untrusted payload values.
//!   Dependency: none.
//!   Outcome: returns the matching `C12MpCat5SettingsJsonValueKind`.
//!
//! Branches (`C12MpCat5Settings::try_new`):
//! - `BRANCH-TRY-NEW-REFUSE-MEMBER-IDENTIFIER-MISMATCH`:
//!   Condition: `params.expected_member != KemIdentifier::C12MpCat5` (such as `C12MpCat3`, `DualC12Bls12_381`, or any `Bb1*` variant from [`kem_port::declaration`]).
//!   Decision: refuses construction ahead of inspecting `params.raw_document` so a foreign KEM member's configuration sub-document is never admitted under `KemIdentifier::C12MpCat5`.
//!   Dependency: closed `KemIdentifier` equality from [`kem_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch { expected: KemIdentifier::C12MpCat5, actual: params.expected_member })`.
//! - `BRANCH-TRY-NEW-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: `params.expected_member == KemIdentifier::C12MpCat5` and `params.raw_document` is `serde_json::Value::Null`, `Value::Bool(_)`, `Value::Number(_)`, `Value::String(_)`, or `Value::Array(_)`.
//!   Decision: classifies `actual_kind` via `C12MpCat5SettingsJsonValueKind::from_json_value` and refuses the non-object document closed without healing or defaulting `null`, arrays, or scalars to `{}`.
//!   Dependency: `C12MpCat5SettingsJsonValueKind::from_json_value`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::NonObjectDocument { member: KemIdentifier::C12MpCat5, expected_kind: C12MpCat5SettingsJsonValueKind::Object, actual_kind })`.
//! - `BRANCH-TRY-NEW-REFUSE-UNEXPECTED-KEYS`:
//!   Condition: `params.expected_member == KemIdentifier::C12MpCat5` and `params.raw_document` is `serde_json::Value::Object(entries)` with `!entries.is_empty()`.
//!   Decision: records `unexpected_key_count = entries.len()`, retains at most the lexicographically smallest `MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS` (`16`) key names in `reported_keys: BTreeSet<String>` without cloning excess keys or retaining untrusted JSON field values, and refuses the extra configuration keys closed (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys { member: KemIdentifier::C12MpCat5, unexpected_key_count, reported_keys })`.
//! - `BRANCH-TRY-NEW-ADMIT-EMPTY-OBJECT`:
//!   Condition: `params.expected_member == KemIdentifier::C12MpCat5` and `params.raw_document` is `serde_json::Value::Object(entries)` with `entries.is_empty()`.
//!   Decision: constructs `C12MpCat5Settings` keeping its validated `member: KemIdentifier` field (`KemIdentifier::C12MpCat5`) private so every live `C12MpCat5Settings` instance is proven to originate from an admitted zero-key JSON object (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Ok(C12MpCat5Settings)`.
//!
//! Branches (`C12MpCat5Settings::member_identifier`, `C12MpCat5Settings::declared_setting_count`, `C12MpCat5Settings::to_canonical_json_object`):
//! - `BRANCH-SETTINGS-ACCESSORS-AND-CANONICAL-JSON`:
//!   Condition: a constructed `C12MpCat5Settings` is queried via `member_identifier(&self)`, `declared_setting_count(&self)`, or `to_canonical_json_object(&self)`.
//!   Decision: `member_identifier` returns the private `KemIdentifier::C12MpCat5` field, `declared_setting_count` returns `C12_MP_CAT5_DECLARED_SETTING_COUNT` (`0`), and `to_canonical_json_object` constructs an empty `serde_json::Value::Object(serde_json::Map::new())`.
//!   Dependency: none.
//!   Outcome: returns `KemIdentifier::C12MpCat5`, `0_usize`, or an empty `serde_json::Value::Object`.
//!
//! Branches (`admit_c12_mp_cat5_settings`):
//! - `BRANCH-ADMIT-REFUSE-MEMBER-IDENTIFIER-MISMATCH`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member != KemIdentifier::C12MpCat5`.
//!   Decision: delegates `C12MpCat5SettingsConstructorParams { expected_member: params.expected_member, raw_document: payload }` to `C12MpCat5Settings::try_new`, which refuses the mismatched member selection as a distinct pre-fold configuration refusal ahead of inspecting `payload`.
//!   Dependency: `C12MpCat5Settings::try_new` over [`kem_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch { expected: KemIdentifier::C12MpCat5, actual: params.expected_member })`.
//! - `BRANCH-ADMIT-REFUSE-NON-OBJECT-PAYLOAD`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member == KemIdentifier::C12MpCat5` and `payload` matching `Value::Null`, `Value::Bool(_)`, `Value::Number(_)`, `Value::String(_)`, or `Value::Array(_)`.
//!   Decision: delegates boundary narrowing to `C12MpCat5Settings::try_new`, which classifies `payload` via `C12MpCat5SettingsJsonValueKind::from_json_value` and refuses non-object configuration payloads without default healing.
//!   Dependency: `C12MpCat5Settings::try_new` and `C12MpCat5SettingsJsonValueKind::from_json_value`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::NonObjectDocument { member: KemIdentifier::C12MpCat5, expected_kind: C12MpCat5SettingsJsonValueKind::Object, actual_kind })`.
//! - `BRANCH-ADMIT-REFUSE-EXTRA-KEYS`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member == KemIdentifier::C12MpCat5` and `payload` matching a non-empty `Value::Object(entries)`.
//!   Decision: delegates zero-setting key admission to `C12MpCat5Settings::try_new`, which refuses every extra configuration key with bounded lexicographical key diagnostics and zero echoed JSON field values (`CR-08`).
//!   Dependency: `C12MpCat5Settings::try_new`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys { member: KemIdentifier::C12MpCat5, unexpected_key_count, reported_keys })`.
//! - `BRANCH-ADMIT-EMPTY-OBJECT`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member == KemIdentifier::C12MpCat5` and `payload` matching an empty `Value::Object(entries)` (`{}`).
//!   Decision: `C12MpCat5Settings::try_new` admits the zero-key settings object and wraps the proven `C12MpCat5Settings` value inside `AdmitC12MpCat5SettingsSuccessReturn` (`CR-08`).
//!   Dependency: `C12MpCat5Settings::try_new`.
//!   Outcome: returns `Ok(AdmitC12MpCat5SettingsSuccessReturn { settings })`.
//!
//! Branches (`C12MpCat5SettingsConfigurationError::fmt` for `std::fmt::Display` and `C12MpCat5SettingsConfigurationError::source` for `std::error::Error`):
//! - `BRANCH-CONFIGURATION-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `C12MpCat5SettingsConfigurationError` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free human-readable diagnostic from canonical identifier spellings (`KemIdentifier::name`, `C12MpCat5SettingsDomain::name`, `C12MpCat5SettingsJsonValueKind::name`), wire codes, key counts, and bounded key names alone, omitting all untrusted JSON field values and `Debug` identifier text.
//!   Dependency: `KemIdentifier::name` from [`kem_port::declaration`], `C12MpCat5SettingsDomain::name`, `C12MpCat5SettingsJsonValueKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-CONFIGURATION-ERROR-SOURCE-NONE`:
//!   Condition: any `C12MpCat5SettingsConfigurationError` variant is inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` confirms every configuration refusal originates directly in `concrete-kem-c12-mp-cat5/settings` with zero wrapped inner cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `C12MpCat5SettingsDomain`, `C12MpCat5SettingsJsonValueKind`, `C12MpCat5Settings`, `AdmitC12MpCat5SettingsDeps`, `AdmitC12MpCat5SettingsParams`, and `AdmitC12MpCat5SettingsSuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set and ordered values in `settings` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed-set enum strictly in declaration and ascending `wire_code` order matching its `ALL` slice, and orders `C12MpCat5Settings`, `AdmitC12MpCat5SettingsDeps`, `AdmitC12MpCat5SettingsParams`, and `AdmitC12MpCat5SettingsSuccessReturn` deterministically by their declared fields.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.
