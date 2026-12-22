//! Holder-scoped `ClockAuthorityScope` and operational call-deadline configuration admission narrowing untrusted JSON documents for `ClockIdentifier::OsClock` over [`clock_port::declaration`].
//!
//! This adapter leaf folder depends exclusively on [`clock_port::declaration`] with zero process-boundary, runtime-timer, or sibling-adapter dependencies, owning the pre-fold configuration intake for `adapter-clock-os`:
//! - Named operational bounds, shipped defaults, and pre-scan intake limits (each carrying its declarative rationale):
//!   - Operational call-deadline bounds `MIN_CALL_DEADLINE_MILLIS` (`MIN_RETRY_DELAY_MILLIS = 1_u64` from [`clock_port::declaration`]) and `MAX_CALL_DEADLINE_MILLIS` (`MAX_RETRY_CEILING_MILLIS = 3_600_000_u64` from [`clock_port::declaration`], strictly `<= MAX_REPRESENTABLE_CLOCK_MILLIS`). Rationale: anchoring the floor to `1` ms forbids zero-millisecond deadlines that fail every clock read or wait immediately, and anchoring the ceiling to `MAX_RETRY_CEILING_MILLIS` (`3_600_000` ms, one hour) bounds every OS clock or timer call to the maximum single `XA-10` retry-backoff wait ceiling so no adapter call can outlive drain and cancellation bounds.
//!   - Shipped operational call-deadline default `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000_u64`, five seconds, lying within `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`). Rationale: applied exclusively by `admit_os_clock_settings` when `"call_deadline_millis"` is omitted from the JSON object so read-only sampling and short waits remain bounded out of the box and tunable from setting-named instrumentation events with zero hidden production defaults elsewhere.
//!   - Pre-scan intake limits `MAX_SETTINGS_OBJECT_KEYS` (`2_usize`, matching `OsClockSettingKey::ALL.len()`) and `MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH` (`64_usize`). Rationale: refusing objects with more than two keys bounds object inspection to constant time ahead of key iteration, and capping `"authority_scope"` text at `64` bytes bounds untrusted string inspection before identifier lookup while leaving fixed headroom above the `32`-byte `"wall_and_monotonic_read_and_wait"` spelling for additive future scopes.
//! - Closed-set setting-key identifier `OsClockSettingKey` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), omitting `std::fmt::Display` so boundary rendering routes exclusively through exhaustive `name(self) -> &'static str` while `Debug` (and `OsClockConfigurationRefusal`'s `Display`) remain strictly diagnostics-only and are never admitted, compared, keyed, or persisted at boundaries:
//!   - Variants `AuthorityScope` (`"authority_scope"`) and `CallDeadlineMillis` (`"call_deadline_millis"`), declaring `OsClockSettingKey::ALL` in declaration order, canonical spelling `OsClockSettingKey::name(self) -> &'static str`, and boundary key admission `OsClockSettingKey::from_name(spelling: &str) -> OsClockSettingKeyReturn`.
//! - Standalone validating four-slot configuration admission function, narrowed payload, and admitted settings types:
//!   - Narrowed untrusted-input target `OsClockSettingsPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding `pub authority_scope: ClockAuthorityScope` and `pub call_deadline_millis: Option<u64>`, constructed from untrusted `serde_json::Value` via `TryFrom<serde_json::Value>` (`OsClockSettingsPayload::try_from` returning `OsClockSettingsPayloadReturn`).
//!   - Fieldless collaborator slot `AdmitOsClockSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding zero collaborators because settings admission is pure pre-fold intake) and trusted caller parameters `AdmitOsClockSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding `pub holder_scope_ceiling: ClockAuthorityScope` supplied by the composition root from the holder's declaration.
//!   - Validated settings value `OsClockSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding private `authority_scope: ClockAuthorityScope` and private `call_deadline_millis: u64` (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`), constructed solely by `admit_os_clock_settings(deps: &AdmitOsClockSettingsDeps, params: AdmitOsClockSettingsParams, payload: serde_json::Value) -> AdmitOsClockSettingsReturn` (`AdmitOsClockSettingsFn`) so unadmitted scopes and out-of-range deadlines are unrepresentable, exposing read-only `OsClockSettings::authority_scope(&self) -> ClockAuthorityScope` and `OsClockSettings::call_deadline_millis(&self) -> u64`.
//!   - Type aliases `OsClockSettingKeyReturn` (`Result<OsClockSettingKey, OsClockConfigurationRefusal>`), `OsClockSettingsPayloadReturn` (`Result<OsClockSettingsPayload, OsClockConfigurationRefusal>`), `AdmitOsClockSettingsReturn` (`Result<OsClockSettings, OsClockConfigurationRefusal>`), and `AdmitOsClockSettingsFn` (`fn(&AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, serde_json::Value) -> AdmitOsClockSettingsReturn`).
//! - Distinct pre-fold configuration refusal `OsClockConfigurationRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, heap-free, secret-free, zero `Arc`/`Rc`, separate from `ClockError`, `OsClockError`, composition refusals, service-declaration refusals, and runtime value refusals):
//!   - Variants `ExpectedJsonObject`, `TooManySettingKeys { actual_key_count: usize, max_key_count: usize }`, `UnknownSettingKey`, `MissingRequiredSetting { setting: OsClockSettingKey }`, `InvalidSettingValueType { setting: OsClockSettingKey }`, `AuthorityScopeSpellingTooLong { actual_byte_length: usize, max_byte_length: usize }`, `ClockDeclaration(ClockDeclarationError)` (carrying the callee's error unchanged and exposing it via `std::error::Error::source`), `AuthorityScopeExceedsHolderCeiling { holder_scope_ceiling: ClockAuthorityScope, requested_scope: ClockAuthorityScope }`, and `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, deterministic seeded valid/malformed settings generators, and coverage-guided fuzz target:
//!   - `Option`-override builders for every owned struct (`AdmitOsClockSettingsDeps`, `AdmitOsClockSettingsParams`, `OsClockSettingsPayload`, and `OsClockSettings`, with `build_os_clock_settings` routing through `admit_os_clock_settings`) plus `build_os_clock_settings_json` for valid untrusted JSON documents.
//!   - Deterministic `proptest`-seeded valid settings generator (`generate_valid_os_clock_settings_documents`) covering all five `ClockAuthorityScope` variants, omitted `call_deadline_millis`, deadline boundary extremes (`MIN_CALL_DEADLINE_MILLIS`, `DEFAULT_CALL_DEADLINE_MILLIS`, `MAX_CALL_DEADLINE_MILLIS`), and interior values paired with admitting `AdmitOsClockSettingsParams`, replaying persisted regression fixtures before seeded generation.
//!   - Malformed-settings generator (`generate_malformed_os_clock_settings_documents`) covering non-object JSON values, objects exceeding `MAX_SETTINGS_OBJECT_KEYS`, unknown keys, missing `"authority_scope"`, non-string `"authority_scope"`, overlong and unrecognized `"authority_scope"` spellings, scopes widening beyond `holder_scope_ceiling`, non-`u64` `"call_deadline_millis"` values (including `null`, negative numbers, floats, strings, booleans, arrays, and objects), and out-of-bounds `"call_deadline_millis"` (`0` and `> MAX_CALL_DEADLINE_MILLIS`).
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in the package's fuzz crate (`fuzz/Cargo.toml`) exercising only the public and `test-support` surface (`admit_os_clock_settings`, `OsClockSettingsPayload::try_from`, and `OsClockSettingKey::from_name`), seeded from `generate_malformed_os_clock_settings_documents` and `generate_valid_os_clock_settings_documents`, with bounded input length and run/duration configuration and reduced failing cases persisted as unit-test regression fixtures.
//!
//! Dependencies:
//! - [`clock_port::declaration`]
//!
//! Requirements:
//! - `XA-06`
//! - `XA-10`
//!
//! Branches (`OsClockSettingKey::name`):
//! - `BRANCH-SETTING-KEY-SPELLING`: Condition: `self` is any closed `OsClockSettingKey` variant (`AuthorityScope` or `CallDeadlineMillis`).
//!   Decision: exhaustive `match` maps `AuthorityScope` to `"authority_scope"` and `CallDeadlineMillis` to `"call_deadline_millis"`. Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`OsClockSettingKey::from_name`):
//! - `BRANCH-SETTING-KEY-FROM-NAME-VALID`: Condition: `spelling` equals `"authority_scope"` or `"call_deadline_millis"`.
//!   Decision: admits the boundary key spelling into `OsClockSettingKey::AuthorityScope` or `OsClockSettingKey::CallDeadlineMillis`. Dependency: none.
//!   Outcome: returns `Ok(OsClockSettingKey)`.
//! - `BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN`: Condition: `spelling` matches neither `"authority_scope"` nor `"call_deadline_millis"`.
//!   Decision: refuses unrecognized setting key text fail-closed at the configuration boundary without echoing raw key text. Dependency: none.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::UnknownSettingKey)`.
//!
//! Branches (`OsClockSettingsPayload::try_from` for `TryFrom<serde_json::Value>`):
//! - `BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT`: Condition: `value` is not `serde_json::Value::Object(_)` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: refuses non-object JSON document fail-closed before key inspection. Dependency: none.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::ExpectedJsonObject)`.
//! - `BRANCH-PAYLOAD-TOO-MANY-KEYS`: Condition: `value` is `serde_json::Value::Object(map)` and `map.len() > MAX_SETTINGS_OBJECT_KEYS` (`2`).
//!   Decision: enforces pre-scan key-count ceiling in constant time ahead of key iteration. Dependency: `serde_json::Map::len`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::TooManySettingKeys { actual_key_count: map.len(), max_key_count: MAX_SETTINGS_OBJECT_KEYS })`.
//! - `BRANCH-PAYLOAD-UNKNOWN-KEY`: Condition: `map.len() <= MAX_SETTINGS_OBJECT_KEYS` and at least one key in `map` fails `OsClockSettingKey::from_name`.
//!   Decision: validates every key in `map` via `OsClockSettingKey::from_name` ahead of value parsing and rejects unrecognized configuration keys fail-closed. Dependency: `OsClockSettingKey::from_name`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::UnknownSettingKey)`.
//! - `BRANCH-PAYLOAD-MISSING-AUTHORITY-SCOPE`: Condition: `map.len() <= MAX_SETTINGS_OBJECT_KEYS`, every key in `map` is recognized by `OsClockSettingKey::from_name`, and `"authority_scope"` is absent from `map`.
//!   Decision: refuses configuration document omitting required holder-scoped `"authority_scope"` so no handle receives an implicit authority grant. Dependency: `OsClockSettingKey::from_name` and `OsClockSettingKey::name`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::MissingRequiredSetting { setting: OsClockSettingKey::AuthorityScope })`.
//! - `BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE`: Condition: all keys in `map` are recognized and `"authority_scope"` maps to a JSON value other than `serde_json::Value::String(_)`.
//!   Decision: rejects non-string `"authority_scope"` value fail-closed. Dependency: `OsClockSettingKey::from_name` and `OsClockSettingKey::name`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::InvalidSettingValueType { setting: OsClockSettingKey::AuthorityScope })`.
//! - `BRANCH-PAYLOAD-AUTHORITY-SCOPE-TOO-LONG`: Condition: all keys in `map` are recognized and `"authority_scope"` is `serde_json::Value::String(text)` with `text.len() > MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH` (`64`).
//!   Decision: enforces pre-admission byte-length ceiling on `"authority_scope"` text before identifier lookup. Dependency: `OsClockSettingKey::from_name`, `OsClockSettingKey::name`, and `str::len`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::AuthorityScopeSpellingTooLong { actual_byte_length: text.len(), max_byte_length: MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH })`.
//! - `BRANCH-PAYLOAD-UNKNOWN-AUTHORITY-SCOPE`: Condition: all keys in `map` are recognized, `"authority_scope"` is a string within `MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH` bytes, and `ClockAuthorityScope::from_name(text)` returns `Err(source)`.
//!   Decision: refuses unrecognized `ClockAuthorityScope` spelling fail-closed and preserves the callee's `ClockDeclarationError` unchanged. Dependency: `OsClockSettingKey::from_name`, `OsClockSettingKey::name`, and `ClockAuthorityScope::from_name`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::ClockDeclaration(source))`.
//! - `BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE`: Condition: all keys in `map` are recognized, `"authority_scope"` is admitted into `ClockAuthorityScope`, and `"call_deadline_millis"` is present with `value.as_u64()` returning `None` (covering `null`, booleans, strings, arrays, objects, negative numbers, fractional numbers, and overflowing integers).
//!   Decision: rejects non-`u64` `"call_deadline_millis"` value fail-closed rather than healing to a default. Dependency: `OsClockSettingKey::from_name`, `OsClockSettingKey::name`, `ClockAuthorityScope::from_name`, and `serde_json::Value::as_u64`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::InvalidSettingValueType { setting: OsClockSettingKey::CallDeadlineMillis })`.
//! - `BRANCH-PAYLOAD-VALID`: Condition: `map` holds `1..=MAX_SETTINGS_OBJECT_KEYS` recognized keys, `"authority_scope"` admits to `ClockAuthorityScope` within `MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH` bytes, and `"call_deadline_millis"` is either absent (`None`) or a `u64` JSON number (`Some(millis)`).
//!   Decision: narrows the untrusted `serde_json::Value` into typed `OsClockSettingsPayload`. Dependency: `OsClockSettingKey::from_name`, `OsClockSettingKey::name`, `ClockAuthorityScope::from_name`, and `serde_json::Value::as_u64`.
//!   Outcome: returns `Ok(OsClockSettingsPayload { authority_scope, call_deadline_millis })`.
//!
//! Branches (`admit_os_clock_settings`):
//! - `BRANCH-ADMIT-PAYLOAD-REFUSED`: Condition: `OsClockSettingsPayload::try_from(payload)` returns `Err(refusal)`.
//!   Decision: narrows untrusted `serde_json::Value` on entry and propagates the configuration refusal unchanged before checking holder scope ceiling or deadline bounds. Dependency: `OsClockSettingsPayload::try_from`.
//!   Outcome: returns `Err(refusal)`.
//! - `BRANCH-ADMIT-AUTHORITY-SCOPE-EXCEEDS-CEILING`: Condition: `OsClockSettingsPayload::try_from(payload)` returns `Ok(narrowed)` and `!params.holder_scope_ceiling.permits_scope(narrowed.authority_scope)`.
//!   Decision: refuses holder scope widening past the composition root's `params.holder_scope_ceiling`. Dependency: `OsClockSettingsPayload::try_from` and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::AuthorityScopeExceedsHolderCeiling { holder_scope_ceiling: params.holder_scope_ceiling, requested_scope: narrowed.authority_scope })`.
//! - `BRANCH-ADMIT-CALL-DEADLINE-OUT-OF-BOUNDS`: Condition: `narrowed.authority_scope` is permitted by `params.holder_scope_ceiling`, and `narrowed.call_deadline_millis` is `Some(millis)` with `millis < MIN_CALL_DEADLINE_MILLIS` (`0_u64`) or `millis > MAX_CALL_DEADLINE_MILLIS` (`3_600_000_u64`).
//!   Decision: rejects explicit operational call deadline outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` fail-closed. Dependency: `OsClockSettingsPayload::try_from` and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Err(OsClockConfigurationRefusal::CallDeadlineOutOfBounds { actual_millis: millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-ADMIT-DEFAULT-CALL-DEADLINE`: Condition: `narrowed.authority_scope` is permitted by `params.holder_scope_ceiling` and `narrowed.call_deadline_millis` is `None`.
//!   Decision: applies declared shipped default `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000_u64`) and admits private fields into `OsClockSettings`. Dependency: `OsClockSettingsPayload::try_from` and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Ok(OsClockSettings)` with `authority_scope() == narrowed.authority_scope` and `call_deadline_millis() == DEFAULT_CALL_DEADLINE_MILLIS`.
//! - `BRANCH-ADMIT-EXPLICIT-CALL-DEADLINE`: Condition: `narrowed.authority_scope` is permitted by `params.holder_scope_ceiling` and `narrowed.call_deadline_millis` is `Some(millis)` within `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: admits `narrowed.authority_scope` and explicit `millis` into private fields of `OsClockSettings`. Dependency: `OsClockSettingsPayload::try_from` and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Ok(OsClockSettings)` with `authority_scope() == narrowed.authority_scope` and `call_deadline_millis() == millis`.
//!
//! Branches (`OsClockSettings::authority_scope`):
//! - `BRANCH-SETTINGS-INSPECT-AUTHORITY-SCOPE`: Condition: `OsClockSettings` borrowed by shared reference.
//!   Decision: reads private `authority_scope` by copy. Dependency: none.
//!   Outcome: returns `ClockAuthorityScope`.
//!
//! Branches (`OsClockSettings::call_deadline_millis`):
//! - `BRANCH-SETTINGS-INSPECT-CALL-DEADLINE`: Condition: `OsClockSettings` borrowed by shared reference.
//!   Decision: reads private `call_deadline_millis` by copy. Dependency: none.
//!   Outcome: returns `u64` within `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!
//! Branches (`OsClockConfigurationRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-CONFIG-REFUSAL-DISPLAY`: Condition: any `OsClockConfigurationRefusal` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats secret-free diagnostics-only failure context rendering closed identifiers via `OsClockSettingKey::name` and `ClockAuthorityScope::name` without echoing raw untrusted JSON text (never used for admission, comparison, keying, or persistence). Dependency: `OsClockSettingKey::name`, `ClockAuthorityScope::name`, `ClockDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`OsClockConfigurationRefusal::source` for `std::error::Error`):
//! - `BRANCH-CONFIG-REFUSAL-SOURCE-CLOCK-DECLARATION`: Condition: `self` is `OsClockConfigurationRefusal::ClockDeclaration(source)`.
//!   Decision: exposes the carried `ClockDeclarationError` unchanged by reference. Dependency: none.
//!   Outcome: returns `Some(source)`.
//! - `BRANCH-CONFIG-REFUSAL-SOURCE-NONE`: Condition: `self` is any `OsClockConfigurationRefusal` variant other than `ClockDeclaration` (`ExpectedJsonObject`, `TooManySettingKeys`, `UnknownSettingKey`, `MissingRequiredSetting`, `InvalidSettingValueType`, `AuthorityScopeSpellingTooLong`, `AuthorityScopeExceedsHolderCeiling`, or `CallDeadlineOutOfBounds`).
//!   Decision: exhaustive `match` over the remaining variants reports no nested underlying error cause. Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `OsClockSettingKey`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `OsClockSettingKey` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `OsClockSettingKey` strictly in ascending declaration order matching `OsClockSettingKey::ALL`. Dependency: none.
//!   Outcome: `OsClockSettingKey::ALL` is strictly ascending under `Ord` and collecting reversed `OsClockSettingKey::ALL` into `BTreeSet` reproduces `OsClockSettingKey::ALL`.
