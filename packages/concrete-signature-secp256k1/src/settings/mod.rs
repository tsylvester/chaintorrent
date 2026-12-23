//! Zero-setting configuration admission refusing extra configuration keys for deterministic `RFC 6979` `secp256k1` over [`signature_port::declaration`].
//!
//! This leaf settings-admission folder sits at the entry of `concrete-signature-secp256k1` with zero `entropy-port`, algebraic-capability, process-boundary, or vendor cryptographic dependencies, admitting solely an empty JSON object (`{}`) at the untrusted `serde_json::Value` configuration boundary and refusing every non-object document or extra key as a distinct pre-fold configuration refusal separate from `SignatureFamilyError` and runtime value refusals (`CR-03`, `X33`).
//! Deterministic `RFC 6979` `secp256k1` carries zero runtime knobs, zero injected randomness (`SignatureCollaboratorSet::None`), zero address derivation, zero public-key recovery, and zero `pq_key_commitment` rotation or `Chain_PQ` migration authority (`Base` chain and claim-voucher scoping only), so forbidding extra configuration keys prevents callers from attempting to inject entropy collaborators, enable forbidden recovery or rotation authority, or weaken explicit-nonce replay rules via settings (`CR-03`, `X33`).
//! Error diagnostics cap recorded key names (`MAX_REPORTED_EXTRA_KEYS` and `MAX_REPORTED_EXTRA_KEY_BYTES`) and discard all JSON field values without descending into nested values so untrusted configuration documents cannot cause unbounded allocation or leak arbitrary payload bytes into logs or errors while preserving deterministic sorted key reporting even if `serde_json` `preserve_order` feature unification is active.
//!
//! Requirements:
//! - `CR-03`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Diagnostic bound constants:
//!   - `MAX_REPORTED_EXTRA_KEYS` (`16`, capping the number of top-level unexpected key names stored in `Secp256k1SettingsError::UnexpectedKeys` so untrusted objects carrying many keys cannot exhaust diagnostic memory while `extra_key_count` preserves the exact total key count).
//!   - `MAX_REPORTED_EXTRA_KEY_BYTES` (`128`, capping each recorded unexpected key name at the largest valid UTF-8 character boundary not exceeding `128` bytes so arbitrarily long untrusted key names cannot exhaust diagnostic memory).
//! - Closed non-object JSON classifier `Secp256k1SettingsNonObjectKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Closed variants `Null`, `Bool`, `Number`, `String`, `Array` (`Object` omitted so non-object refusals cannot represent a JSON object), exposing `pub const ALL: [Self; 5]` in strictly ascending `Ord` order (`[Self::Null, Self::Bool, Self::Number, Self::String, Self::Array]`) and total lowercase snake-case `pub const fn name(self) -> &'static str` returning `"null"`, `"bool"`, `"number"`, `"string"`, or `"array"`.
//! - Untrusted configuration-document narrowing target `Secp256k1SettingsDocument` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding private zero-sized admission state so unvalidated callers cannot bypass boundary validation):
//!   - Implements `TryFrom<serde_json::Value>` with `type Error = Secp256k1SettingsError`, admitting `serde_json::Value::Object(map)` solely when `map.is_empty()` and refusing every non-object JSON value or non-empty JSON object before any downstream code inspects settings (`CR-03`, `X33`).
//! - Admitted zero-setting configuration value `Secp256k1Settings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding private `member_identifier: SignatureIdentifier` fixed to `SignatureIdentifier::Secp256k1` and private `collaborator_set: SignatureCollaboratorSet` fixed to `SignatureCollaboratorSet::None` from [`signature_port::declaration`]):
//!   - Constructed exclusively from an admitted `Secp256k1SettingsDocument` inside `admit_secp256k1_settings` with zero hidden production defaults, making any foreign member identifier or `SignatureCollaboratorSet::RandomSource` state unrepresentable.
//!   - Exposes `pub const fn member_identifier(self) -> SignatureIdentifier` and `pub const fn collaborator_set(self) -> SignatureCollaboratorSet`.
//! - Distinct pre-fold configuration refusal `Secp256k1SettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles, zero raw secret bytes, and zero captured untrusted JSON field values; `std::error::Error::source` returns `None`):
//!   - `NonObjectDocument { member_identifier: SignatureIdentifier, actual_kind: Secp256k1SettingsNonObjectKind }` — emitted when the configuration document is a non-object JSON value; `Display` renders `member_identifier.name()` and `actual_kind.name()`.
//!   - `UnexpectedKeys { member_identifier: SignatureIdentifier, extra_key_count: std::num::NonZeroUsize, reported_keys: BTreeSet<String> }` — emitted when the configuration object carries one or more keys (`NonZeroUsize` making a zero-key error unrepresentable); `reported_keys` holds up to `MAX_REPORTED_EXTRA_KEYS` lexicographically smallest bounded top-level key names truncated at the largest UTF-8 character boundary not exceeding `MAX_REPORTED_EXTRA_KEY_BYTES`, discarding all JSON field values without descending into nested values; `Display` renders `member_identifier.name()`, `extra_key_count`, and the ascending `reported_keys`.
//! - Validating four-slot standalone admission signature and primary function (`admit_secp256k1_settings`):
//!   - `AdmitSecp256k1SettingsDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, fieldless because pure zero-setting admission calls zero injected ports and holds zero `entropy-port` dependency).
//!   - `AdmitSecp256k1SettingsParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, fieldless params slot supplying the four-slot standalone signature).
//!   - `AdmitSecp256k1SettingsSuccessReturn { pub settings: Secp256k1Settings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `AdmitSecp256k1SettingsErrorReturn = Secp256k1SettingsError`, `AdmitSecp256k1SettingsReturn = Result<AdmitSecp256k1SettingsSuccessReturn, AdmitSecp256k1SettingsErrorReturn>`, and `AdmitSecp256k1SettingsFn = fn(&AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, serde_json::Value) -> AdmitSecp256k1SettingsReturn`.
//!   - `pub fn admit_secp256k1_settings(deps: &AdmitSecp256k1SettingsDeps, params: AdmitSecp256k1SettingsParams, payload: serde_json::Value) -> AdmitSecp256k1SettingsReturn` narrows untrusted `payload` via `Secp256k1SettingsDocument::try_from(payload)` on entry and returns either `Ok(AdmitSecp256k1SettingsSuccessReturn { settings })` or the intact `Secp256k1SettingsError` configuration refusal.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `AdmitSecp256k1SettingsDeps`, `AdmitSecp256k1SettingsParams`, `Secp256k1SettingsDocument`, `Secp256k1Settings`, `AdmitSecp256k1SettingsSuccessReturn`, and `Secp256k1SettingsFuzzRegressionCase` (holding `pub raw_json_bytes: Vec<u8>` for persisted fuzz-minimized regression fixtures replayed ahead of new seeded samples on every unit-test run).
//!   - Untrusted-intake invalidator `Secp256k1SettingsDocumentCorruptions` (`#[derive(Default)]` with `pub replacement_value: Option<serde_json::Value>` and `pub extra_entries: Option<BTreeMap<String, serde_json::Value>>`) and `invalidate_secp256k1_settings_document(corruptions: Secp256k1SettingsDocumentCorruptions) -> serde_json::Value` producing corrupted JSON documents from the empty-object baseline without casting.
//!   - Standalone function mock `mock_admit_secp256k1_settings` matching `AdmitSecp256k1SettingsFn` identically with zero extra parameters and returning `Ok(build_admit_secp256k1_settings_success_return(Default::default()))`.
//!   - Named `proptest` strategy return alias `MalformedSecp256k1SettingsStrategy` (`proptest::strategy::BoxedStrategy<serde_json::Value>`) and shrinking malformed-settings generator `arb_malformed_secp256k1_settings() -> MalformedSecp256k1SettingsStrategy` emitting all five `Secp256k1SettingsNonObjectKind` variants, single-key and multi-key extra-setting objects (including forbidden keys attempting to configure entropy collaborators, public-key recovery, `pq_key_commitment` rotation, `Chain_PQ` migration, or signature-byte replay nullifiers), multi-byte UTF-8 keys exceeding `MAX_REPORTED_EXTRA_KEY_BYTES`, and objects exceeding `MAX_REPORTED_EXTRA_KEYS` keys with nested values.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-signature-secp256k1/fuzz` (`fuzz/Cargo.toml`) exercising only the public and `test-support` surface over `admit_secp256k1_settings` and `Secp256k1SettingsDocument::try_from` with configured maximum input length and run count/duration, seeded from `arb_malformed_secp256k1_settings`, with any reduced failing input persisted as a `Secp256k1SettingsFuzzRegressionCase` fixture replayed by the unit tests (`CR-03`, `X33`).
//!
//! Branches (`Secp256k1SettingsNonObjectKind::name`):
//! - `BRANCH-NON-OBJECT-KIND-SPELLING`: Condition: any closed `Secp256k1SettingsNonObjectKind` variant (`Null`, `Bool`, `Number`, `String`, `Array`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str`.
//!
//! Branches (`Secp256k1SettingsDocument::try_from`):
//! - `BRANCH-DOCUMENT-ADMIT-EMPTY-OBJECT`: Condition: untrusted `serde_json::Value` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: boundary narrowing guard verifies the JSON value is an object holding zero keys (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Ok(Secp256k1SettingsDocument)`.
//! - `BRANCH-DOCUMENT-REFUSE-NON-OBJECT`: Condition: untrusted `serde_json::Value` is `Null`, `Bool`, `Number`, `String`, or `Array`.
//!   Decision: exhaustive `match` maps the value to its closed `Secp256k1SettingsNonObjectKind` variant without retaining raw JSON payload bytes (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(Secp256k1SettingsError::NonObjectDocument { member_identifier: SignatureIdentifier::Secp256k1, actual_kind })`.
//! - `BRANCH-DOCUMENT-REFUSE-EXTRA-KEYS`: Condition: untrusted `serde_json::Value` is `serde_json::Value::Object(map)` with `!map.is_empty()` (including any extra key attempting to supply an entropy collaborator, alter deterministic `RFC 6979` signing, enable public-key recovery, grant `pq_key_commitment` rotation or `Chain_PQ` migration authority, weaken explicit-nonce replay keying, or pass any unrecognized key).
//!   Decision: captures the exact non-zero key count via `std::num::NonZeroUsize::new(map.len())` and inserts each top-level key name truncated at the largest valid UTF-8 character boundary not exceeding `MAX_REPORTED_EXTRA_KEY_BYTES` into a `BTreeSet<String>` capped to the `MAX_REPORTED_EXTRA_KEYS` lexicographically smallest keys, discarding all JSON field values without descending into nested values (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(Secp256k1SettingsError::UnexpectedKeys { member_identifier: SignatureIdentifier::Secp256k1, extra_key_count, reported_keys })`.
//!
//! Branches (`Secp256k1Settings::member_identifier`, `Secp256k1Settings::collaborator_set`):
//! - `BRANCH-SETTINGS-IDENTITY-AND-COLLABORATOR-PROJECTION`: Condition: an admitted `Secp256k1Settings` is queried via `member_identifier(self)` or `collaborator_set(self)`.
//!   Decision: returns the invariant private identifier fields established at boundary admission without runtime re-checking (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `SignatureIdentifier::Secp256k1` from `member_identifier` and `SignatureCollaboratorSet::None` from `collaborator_set`.
//!
//! Branches (`admit_secp256k1_settings`):
//! - `BRANCH-ADMIT-SECP256K1-SETTINGS-SUCCESS`: Condition: untrusted `payload: serde_json::Value` narrows cleanly through `Secp256k1SettingsDocument::try_from` as an empty JSON object `{}`.
//!   Decision: constructs `Secp256k1Settings` bound to `SignatureIdentifier::Secp256k1` and `SignatureCollaboratorSet::None` with zero production defaults and zero injected ports (`CR-03`, `X33`).
//!   Dependency: `Secp256k1SettingsDocument::try_from`.
//!   Outcome: returns `Ok(AdmitSecp256k1SettingsSuccessReturn { settings })`.
//! - `BRANCH-ADMIT-SECP256K1-SETTINGS-CONFIGURATION-REFUSAL`: Condition: `Secp256k1SettingsDocument::try_from(payload)` refuses a non-object JSON value or a JSON object carrying one or more extra keys.
//!   Decision: surfaces the distinct pre-fold configuration refusal unchanged without converting it into a family error or runtime value refusal (`CR-03`, `X33`).
//!   Dependency: `Secp256k1SettingsDocument::try_from`.
//!   Outcome: returns `Err(error)` carrying the intact `Secp256k1SettingsError` (`NonObjectDocument` or `UnexpectedKeys`).
