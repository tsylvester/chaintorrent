//! Strict zero-setting configuration admission and holder-scoped least-authority handle-scope intake for operating-system cryptographic randomness over [`entropy_port::declaration`].
//!
//! This leaf folder of `adapter-entropy-os` depends exclusively on [`entropy_port::declaration`] and owns pre-fold configuration admission for `EntropyIdentifier::Os`, narrowing untrusted `serde_json::Value` configuration documents at entry, refusing non-object JSON values and extra or unrecognized configuration keys as distinct pre-fold configuration refusals before declaration-graph folding and adapter construction, and admitting holder-scoped least-authority `EntropyHandleScope` draw-width intervals within `EntropyDrawBounds` (`MIN_ENTROPY_DRAW_BYTE_LENGTH..=MAX_ENTROPY_DRAW_BYTE_LENGTH`):
//! - Adapter draw-width domain constants `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH: usize = MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`) and `OS_ENTROPY_MAX_DRAW_BYTE_LENGTH: usize = MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`), matching the full `4 KiB`-bounded operating-system CSPRNG family draw domain without hidden production defaults.
//! - Closed non-object JSON value-kind identifier `OsEntropyJsonValueKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `Null`, `Bool`, `Number`, `String`, and `Array` (`OsEntropyJsonValueKind::ALL`, with no shared variant prefix or suffix), total canonical snake-case boundary spelling `OsEntropyJsonValueKind::name(self) -> &'static str` (`"null"`, `"boolean"`, `"number"`, `"string"`, `"array"`), and fallible boundary admission `OsEntropyJsonValueKind::try_from_name(name: &str) -> OsEntropyJsonValueKindReturn` (`Result<OsEntropyJsonValueKind, OsEntropyConfigurationRefusal>`, paired with `TryFrom<&str>`).
//! - Distinct pre-fold configuration-refusal error `OsEntropyConfigurationRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero raw secrets and no shared variant prefix or suffix) declaring `NonObjectDocument { actual_kind: OsEntropyJsonValueKind }`, `UnexpectedKeys { unexpected_keys: BTreeSet<String> }`, `UnknownJsonValueKindSpelling`, and `Declaration(EntropyDeclarationError)` carrying `EntropyDeclarationError` intact;
//!   rationale: separating `OsEntropyConfigurationRefusal` from `EntropyError`, composition refusals, and pre-fold service-declaration refusals keeps pre-run configuration intake failures distinct from post-admission runtime family errors while preserving typed `Error::source` downcasting to `EntropyDeclarationError`.
//! - Narrowed zero-setting boundary payload `AdmitOsEntropySettingsPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless struct) constructed from untrusted JSON solely through `AdmitOsEntropySettingsPayload::try_from_json(payload: serde_json::Value) -> AdmitOsEntropySettingsPayloadReturn` (`Result<AdmitOsEntropySettingsPayload, OsEntropyConfigurationRefusal>`, paired with `TryFrom<serde_json::Value>`);
//!   rationale: `EntropyIdentifier::Os` exposes zero user-tunable cryptographic or operational knobs, so admitting only an empty JSON object `{}` and refusing `null`, scalars, arrays, and every present object key fails closed against misrouted member settings or forbidden entropy overrides before the DAG fold.
//! - Holder-scoped admitted settings value object `OsEntropySettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `member_draw_bounds: EntropyDrawBounds` (`OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`) and private `handle_scope: EntropyHandleScope`, constructed solely through `OsEntropySettings::try_new(params: OsEntropySettingsConstructorParams) -> OsEntropySettingsReturn` (`Result<OsEntropySettings, OsEntropyConfigurationRefusal>` over `min_draw_byte_length: usize` and `max_draw_byte_length: usize`),
//!   inspected via `identifier` (`EntropyIdentifier::Os`), `member_draw_bounds`, `handle_scope`, `allowed_draw_bounds`, and `admits_draw_byte_length`, and monotonically narrowed without widening via `OsEntropySettings::try_narrow_handle_scope(&self, narrower_draw_bounds: EntropyDrawBounds) -> OsEntropySettingsReturn`;
//!   rationale: each `IEntropyPort` handle confers draw-width authority, so composition roots scope every constructed handle to its holder's declared draw-width interval and forbid any holder from widening its handle's scope.
//! - Standalone four-slot validating admission `admit_os_entropy_settings(deps: &AdmitOsEntropySettingsDeps, params: AdmitOsEntropySettingsParams, payload: serde_json::Value) -> AdmitOsEntropySettingsReturn` (`AdmitOsEntropySettingsFn`, returning `Result<AdmitOsEntropySettingsSuccessReturn, OsEntropyConfigurationRefusal>` with fieldless `AdmitOsEntropySettingsDeps {}`, `AdmitOsEntropySettingsParams { min_draw_byte_length: usize, max_draw_byte_length: usize }`, and `AdmitOsEntropySettingsSuccessReturn { settings: OsEntropySettings }`, with every parameter and return type named in `interface.rs` and zero numeric `as` casts).
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and document invalidator (`DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH: usize = 32` and `DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH: usize = 64` interior defaults; `AdmitOsEntropySettingsDepsOverrides` + `build_admit_os_entropy_settings_deps`, `AdmitOsEntropySettingsParamsOverrides` + `build_admit_os_entropy_settings_params`, `AdmitOsEntropySettingsPayloadOverrides` + `build_admit_os_entropy_settings_payload`, `OsEntropySettingsConstructorParamsOverrides` + `build_os_entropy_settings_constructor_params` + `build_os_entropy_settings`, `AdmitOsEntropySettingsSuccessReturnOverrides` + `build_admit_os_entropy_settings_success_return`, `build_valid_os_entropy_settings_json`, `OsEntropySettingsDocumentCorruptions` + `invalidate_os_entropy_settings_document`, and function mock `mock_admit_os_entropy_settings`);
//!   rationale: choosing the `32..=64` interior default sub-interval strictly inside `1..=4096` leaves room below `32` and above `64` within the family domain so narrowing and widening tests discriminate both directions without saturating incidentally at the family bounds.
//! - `#[cfg(any(test, feature = "test-support"))]` `proptest` shrinking malformed-settings generators (`arb_valid_os_entropy_settings_params`, `arb_invalid_os_entropy_settings_params`, `arb_non_object_os_entropy_settings_json`, `arb_extra_keys_os_entropy_settings_json`, and `arb_malformed_os_entropy_settings_json` configured with `FileFailurePersistence` persisted regression-fixture replay so reduced failing cases replay ahead of seeded runs) and deterministic seed-corpus builder (`OsEntropySettingsFuzzSeedEntry`, `OsEntropySettingsFuzzSeedCorpus`, and `build_os_entropy_settings_fuzz_seed_corpus`) seeding coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-entropy-os/fuzz` over the public and `test-support` surface alone.
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`OsEntropyJsonValueKind::name`):
//! - `BRANCH-JSON-VALUE-KIND-SPELLING`: Condition: `self` is any closed `OsEntropyJsonValueKind` variant (`Null`, `Bool`, `Number`, `String`, or `Array`). Decision: exhaustive `match` with no wildcard arm maps `Null` to `"null"`, `Bool` to `"boolean"`, `Number` to `"number"`, `String` to `"string"`, and `Array` to `"array"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` boundary spelling.
//!
//! Branches (`OsEntropyJsonValueKind::try_from_name` and `TryFrom<&str>` for `OsEntropyJsonValueKind`):
//! - `BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING`: Condition: `name` equals the canonical `OsEntropyJsonValueKind::name` spelling of a variant in `OsEntropyJsonValueKind::ALL` (`"null"`, `"boolean"`, `"number"`, `"string"`, or `"array"`). Decision: compares `name` against each variant's `OsEntropyJsonValueKind::name` spelling in `OsEntropyJsonValueKind::ALL` and selects the matching typed identifier. Dependency: `OsEntropyJsonValueKind::name`. Outcome: returns `Ok(kind)` carrying the matching `OsEntropyJsonValueKind` variant.
//! - `BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING`: Condition: `name` matches no variant's `OsEntropyJsonValueKind::name` spelling in `OsEntropyJsonValueKind::ALL` (including `"object"`, empty text, non-canonical casing, surrounding whitespace, or unrecognized text). Decision: refuses unmapped boundary text without fallback. Dependency: `OsEntropyJsonValueKind::name`. Outcome: returns `Err(OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling)`.
//!
//! Branches (`OsEntropyJsonValueKind::fmt` for `std::fmt::Display`):
//! - `BRANCH-JSON-VALUE-KIND-DISPLAY`: Condition: `OsEntropyJsonValueKind` formatted through `std::fmt::Display` for human-readable diagnostics (never as an admitted, compared, keyed, or persisted boundary name, which calls `self.name()`). Decision: writes the canonical spelling returned by `self.name()`. Dependency: `OsEntropyJsonValueKind::name` and `std::fmt::Formatter::write_str`. Outcome: writes the canonical JSON kind spelling and returns `std::fmt::Result`.
//!
//! Branches (`AdmitOsEntropySettingsPayload::try_from_json` and `TryFrom<serde_json::Value>` for `AdmitOsEntropySettingsPayload`):
//! - `BRANCH-PAYLOAD-REFUSE-NON-OBJECT`: Condition: `payload` is `serde_json::Value::Null`, `serde_json::Value::Bool(_)`, `serde_json::Value::Number(_)`, `serde_json::Value::String(_)`, or `serde_json::Value::Array(_)`. Decision: exhaustive `match` with no wildcard arm maps the non-object value to its `OsEntropyJsonValueKind` (`Null`, `Bool`, `Number`, `String`, or `Array`) and refuses it without coercing `null` or empty arrays into `{}`; rationale: refusing `null` and non-object JSON values prevents hidden defaults from healing malformed configuration documents before the DAG fold. Dependency: none. Outcome: returns `Err(OsEntropyConfigurationRefusal::NonObjectDocument { actual_kind })`.
//! - `BRANCH-PAYLOAD-REFUSE-UNEXPECTED-KEYS`: Condition: `payload` is `serde_json::Value::Object(map)` and `!map.is_empty()`. Decision: collects every key in `map` into a deterministic `BTreeSet<String>` (`unexpected_keys`) and refuses the document; rationale: `EntropyIdentifier::Os` declares zero operational settings, so every present object key is an unrecognized or forbidden configuration key refused closed before the DAG fold. Dependency: none. Outcome: returns `Err(OsEntropyConfigurationRefusal::UnexpectedKeys { unexpected_keys })` with non-empty lexicographically ordered `unexpected_keys`.
//! - `BRANCH-PAYLOAD-ADMIT-EMPTY-OBJECT`: Condition: `payload` is `serde_json::Value::Object(map)` and `map.is_empty()` (`{}`). Decision: admits the verified zero-key JSON object into `AdmitOsEntropySettingsPayload`. Dependency: none. Outcome: returns `Ok(AdmitOsEntropySettingsPayload {})`.
//!
//! Branches (`OsEntropySettings::try_new`):
//! - `BRANCH-SETTINGS-ZERO-MIN-DRAW-WIDTH`: Condition: `params.min_draw_byte_length < OS_ENTROPY_MIN_DRAW_BYTE_LENGTH` (`0`). Decision: validates `member_draw_bounds` (`OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`) and `holder_draw_bounds` (`params.min_draw_byte_length..=params.max_draw_byte_length`) via `EntropyDrawBounds::try_new` and surfaces the zero-width minimum rejection intact inside `OsEntropyConfigurationRefusal::Declaration`. Dependency: `EntropyDrawBounds::try_new`. Outcome: returns `Err(OsEntropyConfigurationRefusal::Declaration(EntropyDeclarationError::ZeroMinDrawByteLength))`.
//! - `BRANCH-SETTINGS-MAX-DRAW-WIDTH-EXCEEDS-CEILING`: Condition: `params.min_draw_byte_length >= OS_ENTROPY_MIN_DRAW_BYTE_LENGTH` and `params.max_draw_byte_length > OS_ENTROPY_MAX_DRAW_BYTE_LENGTH` (`4096`). Decision: delegates draw-bound validation to `EntropyDrawBounds::try_new` and surfaces the ceiling-breach rejection intact inside `OsEntropyConfigurationRefusal::Declaration`. Dependency: `EntropyDrawBounds::try_new`. Outcome: returns `Err(OsEntropyConfigurationRefusal::Declaration(EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling { max_draw_byte_length: params.max_draw_byte_length, ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH }))`.
//! - `BRANCH-SETTINGS-INVERTED-DRAW-BOUNDS`: Condition: `params.min_draw_byte_length >= OS_ENTROPY_MIN_DRAW_BYTE_LENGTH`, `params.max_draw_byte_length <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`, and `params.min_draw_byte_length > params.max_draw_byte_length`. Decision: delegates draw-bound validation to `EntropyDrawBounds::try_new` and surfaces the inverted-interval rejection intact inside `OsEntropyConfigurationRefusal::Declaration`. Dependency: `EntropyDrawBounds::try_new`. Outcome: returns `Err(OsEntropyConfigurationRefusal::Declaration(EntropyDeclarationError::InvertedDrawBounds { min_draw_byte_length: params.min_draw_byte_length, max_draw_byte_length: params.max_draw_byte_length }))`.
//! - `BRANCH-SETTINGS-VALID`: Condition: `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH <= params.min_draw_byte_length`, `params.min_draw_byte_length <= params.max_draw_byte_length`, and `params.max_draw_byte_length <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`.
//!   Decision: constructs `member_draw_bounds` (`1..=4096`) and `holder_draw_bounds` via `EntropyDrawBounds::try_new` and binds `handle_scope` via `EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams { member_draw_bounds, holder_draw_bounds })` (propagating any `EntropyDeclarationError` intact via `OsEntropyConfigurationRefusal::Declaration` without panicking); rationale: binding `EntropyHandleScope` at settings construction ensures every constructed `adapter-entropy-os` handle holds only the draw-width authority its holder's declaration names.
//!   Dependency: `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new`. Outcome: returns `Ok(OsEntropySettings)` storing `member_draw_bounds` (`1..=4096`) and holder-scoped `handle_scope`.
//!
//! Branches (`OsEntropySettings` inspection accessors):
//! - `BRANCH-SETTINGS-INSPECT-IDENTIFIER`: Condition: validated `OsEntropySettings` queried via `OsEntropySettings::identifier`. Decision: returns the closed member identifier for the operating-system entropy adapter. Dependency: none. Outcome: returns `EntropyIdentifier::Os`.
//! - `BRANCH-SETTINGS-INSPECT-MEMBER-DRAW-BOUNDS`: Condition: validated `OsEntropySettings` queried via `OsEntropySettings::member_draw_bounds`. Decision: reads `self.member_draw_bounds` by value. Dependency: none. Outcome: returns `EntropyDrawBounds` spanning `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH` (`1..=4096`).
//! - `BRANCH-SETTINGS-INSPECT-HANDLE-SCOPE`: Condition: validated `OsEntropySettings` queried via `OsEntropySettings::handle_scope`. Decision: reads `self.handle_scope` by value. Dependency: none. Outcome: returns the holder-scoped `EntropyHandleScope` by value.
//! - `BRANCH-SETTINGS-INSPECT-ALLOWED-DRAW-BOUNDS`: Condition: validated `OsEntropySettings` queried via `OsEntropySettings::allowed_draw_bounds`. Decision: delegates to `self.handle_scope.allowed_draw_bounds()`. Dependency: `EntropyHandleScope::allowed_draw_bounds`. Outcome: returns the holder's admitted `EntropyDrawBounds` by value.
//!
//! Branches (`OsEntropySettings::admits_draw_byte_length`):
//! - `BRANCH-SETTINGS-ADMITS-DRAW-WIDTH`: Condition: `self.handle_scope.admits_draw_byte_length(draw_byte_length)` is `true`. Decision: delegates draw-width membership checking to `EntropyHandleScope::admits_draw_byte_length`. Dependency: `EntropyHandleScope::admits_draw_byte_length`. Outcome: returns `true`.
//! - `BRANCH-SETTINGS-REJECTS-DRAW-WIDTH`: Condition: `self.handle_scope.admits_draw_byte_length(draw_byte_length)` is `false`. Decision: rejects `draw_byte_length` outside this handle's admitted draw-width interval even when `draw_byte_length` lies inside the wider `1..=4096` operating-system adapter domain. Dependency: `EntropyHandleScope::admits_draw_byte_length`. Outcome: returns `false`.
//!
//! Branches (`OsEntropySettings::try_narrow_handle_scope`):
//! - `BRANCH-SETTINGS-NARROW-WIDENING-REFUSED`: Condition: `!self.allowed_draw_bounds().encloses(narrower_draw_bounds)` (`narrower_draw_bounds` lowers the minimum below `self.allowed_draw_bounds().min_draw_byte_length()` or raises the maximum above `self.allowed_draw_bounds().max_draw_byte_length()`).
//!   Decision: delegates monotonic narrowing to `self.handle_scope.try_narrow(narrower_draw_bounds)` and surfaces the widening refusal intact inside `OsEntropyConfigurationRefusal::Declaration`; rationale: holder-scoped handles are monotonic least-authority capabilities that may be narrowed for an inner collaborator with stricter draw-width needs and never widened beyond the draw-width authority already granted.
//!   Dependency: `EntropyHandleScope::try_narrow`. Outcome: returns `Err(OsEntropyConfigurationRefusal::Declaration(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: self.allowed_draw_bounds(), requested_bounds: narrower_draw_bounds }))`.
//! - `BRANCH-SETTINGS-NARROW-VALID`: Condition: `self.allowed_draw_bounds().encloses(narrower_draw_bounds)`. Decision: narrows `self.handle_scope` via `self.handle_scope.try_narrow(narrower_draw_bounds)` while preserving `self.member_draw_bounds`. Dependency: `EntropyHandleScope::try_narrow`. Outcome: returns `Ok(OsEntropySettings)` carrying `member_draw_bounds: self.member_draw_bounds` and the narrowed `EntropyHandleScope` bounded to `narrower_draw_bounds`.
//!
//! Branches (`admit_os_entropy_settings`):
//! - `BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT`: Condition: `payload` is not `serde_json::Value::Object(_)` (`Null`, `Bool`, `Number`, `String`, or `Array`), regardless of whether `params` carries valid or out-of-bounds draw widths.
//!   Decision: destructures `deps` (`&AdmitOsEntropySettingsDeps {}`) and narrows `payload` at function entry via `AdmitOsEntropySettingsPayload::try_from_json(payload)` before inspecting `params`; rationale: narrowing untrusted boundary data at entry ensures malformed JSON configuration documents fail closed as document-shape configuration refusals before downstream parameter checks run.
//!   Dependency: `AdmitOsEntropySettingsPayload::try_from_json`. Outcome: returns `Err(OsEntropyConfigurationRefusal::NonObjectDocument { actual_kind })`.
//! - `BRANCH-ADMIT-REFUSE-UNEXPECTED-KEYS`: Condition: `payload` is `serde_json::Value::Object(map)` with `!map.is_empty()`, regardless of whether `params` carries valid or out-of-bounds draw widths.
//!   Decision: destructures `deps` (`&AdmitOsEntropySettingsDeps {}`) and narrows `payload` at function entry via `AdmitOsEntropySettingsPayload::try_from_json(payload)`, refusing all present configuration keys as unrecognized zero-setting keys before inspecting `params`.
//!   Dependency: `AdmitOsEntropySettingsPayload::try_from_json`. Outcome: returns `Err(OsEntropyConfigurationRefusal::UnexpectedKeys { unexpected_keys })`.
//! - `BRANCH-ADMIT-REFUSE-INVALID-DRAW-BOUNDS`: Condition: `payload` is an empty JSON object `{}` (`AdmitOsEntropySettingsPayload::try_from_json` returns `Ok`) and `params` violates `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH <= params.min_draw_byte_length <= params.max_draw_byte_length <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`.
//!   Decision: constructs `OsEntropySettingsConstructorParams` from `params` after entry payload narrowing succeeds, delegates draw-width and handle-scope validation to `OsEntropySettings::try_new`, and surfaces the resulting `OsEntropyConfigurationRefusal::Declaration` unchanged.
//!   Dependency: `AdmitOsEntropySettingsPayload::try_from_json` and `OsEntropySettings::try_new`. Outcome: returns `Err(OsEntropyConfigurationRefusal::Declaration(error))` carrying `ZeroMinDrawByteLength`, `MaxDrawByteLengthExceedsFamilyCeiling`, or `InvertedDrawBounds` intact.
//! - `BRANCH-ADMIT-VALID-ZERO-SETTING-SCOPE`: Condition: `payload` is an empty JSON object `{}` and `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH <= params.min_draw_byte_length <= params.max_draw_byte_length <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`.
//!   Decision: destructures `deps`, narrows `payload` via `AdmitOsEntropySettingsPayload::try_from_json`, constructs holder-scoped `OsEntropySettings` via `OsEntropySettings::try_new`, and wraps it in `AdmitOsEntropySettingsSuccessReturn`.
//!   Dependency: `AdmitOsEntropySettingsPayload::try_from_json` and `OsEntropySettings::try_new`. Outcome: returns `Ok(AdmitOsEntropySettingsSuccessReturn { settings })`.
//!
//! Branches (`OsEntropyConfigurationRefusal::fmt` for `std::fmt::Display` and `OsEntropyConfigurationRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `OsEntropyConfigurationRefusal` variant formatted via `std::fmt::Display`. Decision: exhaustive `match` with no wildcard arm formats non-secret JSON kind (`OsEntropyJsonValueKind::name`), lexicographically ordered unrecognized configuration key names, unknown JSON kind spelling refusal, or inner `EntropyDeclarationError` diagnostic facts without raw secret bytes. Dependency: `OsEntropyJsonValueKind::name`, `EntropyDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-SOURCE-DECLARATION`: Condition: `std::error::Error::source` called on `OsEntropyConfigurationRefusal::Declaration(inner)`. Decision: exposes a shared reference to the carried `EntropyDeclarationError` for typed reference downcasting. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-REFUSAL-SOURCE-LOCAL`: Condition: `std::error::Error::source` called on any locally originated `OsEntropyConfigurationRefusal` variant (`NonObjectDocument`, `UnexpectedKeys`, or `UnknownJsonValueKindSpelling`). Decision: exhaustive `match` with no wildcard arm identifies no lower error source. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering on `OsEntropyJsonValueKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `OsEntropyJsonValueKind` variants are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders `OsEntropyJsonValueKind::ALL` strictly in ascending declaration order. Dependency: none. Outcome: `OsEntropyJsonValueKind::ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod interface;

use std::collections::BTreeSet;

use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, EntropyIdentifier,
};

pub use self::interface::{
    AdmitOsEntropySettingsDeps, AdmitOsEntropySettingsFn, AdmitOsEntropySettingsParams,
    AdmitOsEntropySettingsPayload, AdmitOsEntropySettingsPayloadReturn,
    AdmitOsEntropySettingsReturn, AdmitOsEntropySettingsSuccessReturn,
    OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
    OsEntropyConfigurationRefusal, OsEntropyJsonValueKind, OsEntropyJsonValueKindReturn,
    OsEntropySettings, OsEntropySettingsConstructorParams, OsEntropySettingsReturn,
};
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitOsEntropySettingsDepsOverrides, AdmitOsEntropySettingsParamsOverrides,
    AdmitOsEntropySettingsPayloadOverrides, AdmitOsEntropySettingsSuccessReturnOverrides,
    DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH, DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
    OsEntropySettingsConstructorParamsOverrides, OsEntropySettingsDocumentCorruptions,
    OsEntropySettingsFuzzSeedCorpus, OsEntropySettingsFuzzSeedEntry,
    arb_extra_keys_os_entropy_settings_json, arb_invalid_os_entropy_settings_params,
    arb_malformed_os_entropy_settings_json, arb_non_object_os_entropy_settings_json,
    arb_valid_os_entropy_settings_params, build_admit_os_entropy_settings_deps,
    build_admit_os_entropy_settings_params, build_admit_os_entropy_settings_payload,
    build_admit_os_entropy_settings_success_return, build_os_entropy_settings,
    build_os_entropy_settings_constructor_params, build_os_entropy_settings_fuzz_seed_corpus,
    build_valid_os_entropy_settings_json, invalidate_os_entropy_settings_document,
    mock_admit_os_entropy_settings,
};
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit_and_refusal;
#[cfg(test)]
mod test_settings;

impl OsEntropyJsonValueKind {
    /// Closed list of every non-object JSON value kind refused by [`AdmitOsEntropySettingsPayload::try_from_json`].
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Returns the total canonical snake-case boundary spelling for this non-object JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "boolean",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
        }
    }

    /// Admits canonical boundary text into its typed [`OsEntropyJsonValueKind`].
    pub fn try_from_name(name: &str) -> OsEntropyJsonValueKindReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling)
    }
}

impl TryFrom<&str> for OsEntropyJsonValueKind {
    type Error = OsEntropyConfigurationRefusal;

    fn try_from(value: &str) -> OsEntropyJsonValueKindReturn {
        Self::try_from_name(value)
    }
}

impl std::fmt::Display for OsEntropyJsonValueKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::fmt::Display for OsEntropyConfigurationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonObjectDocument { actual_kind } => write!(
                f,
                "OS entropy settings document must be an empty JSON object, received {}",
                actual_kind.name()
            ),
            Self::UnexpectedKeys { unexpected_keys } => {
                f.write_str(
                    "OS entropy settings document declares zero keys; refused unexpected keys: ",
                )?;
                for (index, key) in unexpected_keys.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    f.write_str(key)?;
                }
                Ok(())
            }
            Self::UnknownJsonValueKindSpelling => {
                f.write_str("unrecognized OS entropy non-object JSON value kind spelling")
            }
            Self::Declaration(inner) => {
                write!(
                    f,
                    "OS entropy holder draw-width declaration refused: {inner}"
                )
            }
        }
    }
}

impl std::error::Error for OsEntropyConfigurationRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::NonObjectDocument { .. }
            | Self::UnexpectedKeys { .. }
            | Self::UnknownJsonValueKindSpelling => None,
        }
    }
}

impl AdmitOsEntropySettingsPayload {
    /// Narrows an untrusted [`serde_json::Value`] configuration document into a verified zero-key [`AdmitOsEntropySettingsPayload`].
    pub fn try_from_json(payload: serde_json::Value) -> AdmitOsEntropySettingsPayloadReturn {
        match payload {
            serde_json::Value::Null => Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Null,
            }),
            serde_json::Value::Bool(_) => Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Bool,
            }),
            serde_json::Value::Number(_) => Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Number,
            }),
            serde_json::Value::String(_) => Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::String,
            }),
            serde_json::Value::Array(_) => Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Array,
            }),
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    Ok(Self {})
                } else {
                    let unexpected_keys: BTreeSet<String> =
                        map.into_iter().map(|(key, _)| key).collect();
                    Err(OsEntropyConfigurationRefusal::UnexpectedKeys { unexpected_keys })
                }
            }
        }
    }
}

impl TryFrom<serde_json::Value> for AdmitOsEntropySettingsPayload {
    type Error = OsEntropyConfigurationRefusal;

    fn try_from(value: serde_json::Value) -> AdmitOsEntropySettingsPayloadReturn {
        Self::try_from_json(value)
    }
}

impl OsEntropySettings {
    /// Validates `params` draw-width bounds inside `1..=4096` and binds a holder-scoped [`EntropyHandleScope`].
    pub fn try_new(params: OsEntropySettingsConstructorParams) -> OsEntropySettingsReturn {
        let member_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
            max_draw_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
        })
        .map_err(OsEntropyConfigurationRefusal::Declaration)?;
        let holder_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: params.min_draw_byte_length,
            max_draw_byte_length: params.max_draw_byte_length,
        })
        .map_err(OsEntropyConfigurationRefusal::Declaration)?;
        let handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
            member_draw_bounds,
            holder_draw_bounds,
        })
        .map_err(OsEntropyConfigurationRefusal::Declaration)?;
        Ok(Self {
            member_draw_bounds,
            handle_scope,
        })
    }

    /// Returns [`EntropyIdentifier::Os`], the closed member identifier for operating-system randomness.
    #[must_use]
    pub const fn identifier(&self) -> EntropyIdentifier {
        EntropyIdentifier::Os
    }

    /// Returns the operating-system adapter's outer [`EntropyDrawBounds`] (`1..=4096`).
    #[must_use]
    pub const fn member_draw_bounds(&self) -> EntropyDrawBounds {
        self.member_draw_bounds
    }

    /// Returns the holder-scoped least-authority [`EntropyHandleScope`] bound at construction.
    #[must_use]
    pub const fn handle_scope(&self) -> EntropyHandleScope {
        self.handle_scope
    }

    /// Returns the holder's admitted [`EntropyDrawBounds`] sub-interval.
    #[must_use]
    pub const fn allowed_draw_bounds(&self) -> EntropyDrawBounds {
        self.handle_scope.allowed_draw_bounds()
    }

    /// Returns `true` when `draw_byte_length` lies inside this handle's admitted holder draw-width interval.
    #[must_use]
    pub const fn admits_draw_byte_length(&self, draw_byte_length: usize) -> bool {
        self.handle_scope.admits_draw_byte_length(draw_byte_length)
    }

    /// Monotonically narrows `handle_scope` to `narrower_draw_bounds` without permitting any lower or upper widening.
    pub fn try_narrow_handle_scope(
        &self,
        narrower_draw_bounds: EntropyDrawBounds,
    ) -> OsEntropySettingsReturn {
        let narrowed_scope = self
            .handle_scope
            .try_narrow(narrower_draw_bounds)
            .map_err(OsEntropyConfigurationRefusal::Declaration)?;
        Ok(Self {
            member_draw_bounds: self.member_draw_bounds,
            handle_scope: narrowed_scope,
        })
    }
}

/// Validates an untrusted [`serde_json::Value`] configuration document for [`EntropyIdentifier::Os`] at entry and binds holder-scoped [`OsEntropySettings`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-ADMIT-REFUSE-UNEXPECTED-KEYS, BRANCH-ADMIT-REFUSE-INVALID-DRAW-BOUNDS, BRANCH-ADMIT-VALID-ZERO-SETTING-SCOPE
/// // Contract: admit_os_entropy_settings refuses non-object JSON and extra keys before checking params, refuses invalid draw bounds on {}, and admits {} with valid holder bounds.
/// // Arrange: fieldless deps, valid holder bounds 16..=64, invalid zero-min bounds 0..=64, {}, null, and {"seed": 7}.
/// // Act: invoke admit_os_entropy_settings across valid {}, null with invalid bounds, {"seed": 7} with invalid bounds, and {} with zero-min bounds.
/// // Assert: valid {} returns Ok scoped to 16..=64; null returns NonObjectDocument(Null); {"seed": 7} returns UnexpectedKeys({"seed"}); {} with 0..=64 returns Declaration(ZeroMinDrawByteLength).
/// use std::collections::BTreeSet;
/// use adapter_entropy_os::settings::{
///     AdmitOsEntropySettingsDeps, AdmitOsEntropySettingsParams, OsEntropyConfigurationRefusal,
///     OsEntropyJsonValueKind, admit_os_entropy_settings,
/// };
/// use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
///
/// // Arrange
/// let deps = AdmitOsEntropySettingsDeps {};
/// let valid_params = AdmitOsEntropySettingsParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 64,
/// };
/// let invalid_params = AdmitOsEntropySettingsParams {
///     min_draw_byte_length: 0,
///     max_draw_byte_length: 64,
/// };
///
/// // Act
/// let admitted = admit_os_entropy_settings(&deps, valid_params, serde_json::json!({}))?;
/// let refused_non_object =
///     admit_os_entropy_settings(&deps, invalid_params, serde_json::Value::Null);
/// let refused_extra_key =
///     admit_os_entropy_settings(&deps, invalid_params, serde_json::json!({ "seed": 7 }));
/// let refused_bounds =
///     admit_os_entropy_settings(&deps, invalid_params, serde_json::json!({}));
///
/// // Assert
/// assert_eq!(admitted.settings.identifier(), EntropyIdentifier::Os);
/// assert!(admitted.settings.admits_draw_byte_length(32));
/// assert!(!admitted.settings.admits_draw_byte_length(8));
/// assert_eq!(
///     refused_non_object,
///     Err(OsEntropyConfigurationRefusal::NonObjectDocument {
///         actual_kind: OsEntropyJsonValueKind::Null,
///     })
/// );
/// assert_eq!(
///     refused_extra_key,
///     Err(OsEntropyConfigurationRefusal::UnexpectedKeys {
///         unexpected_keys: BTreeSet::from([String::from("seed")]),
///     })
/// );
/// assert_eq!(
///     refused_bounds,
///     Err(OsEntropyConfigurationRefusal::Declaration(
///         EntropyDeclarationError::ZeroMinDrawByteLength
///     ))
/// );
/// Ok::<(), OsEntropyConfigurationRefusal>(())
/// ```
pub fn admit_os_entropy_settings(
    deps: &AdmitOsEntropySettingsDeps,
    params: AdmitOsEntropySettingsParams,
    payload: serde_json::Value,
) -> AdmitOsEntropySettingsReturn {
    let &AdmitOsEntropySettingsDeps {} = deps;
    let AdmitOsEntropySettingsPayload {} = AdmitOsEntropySettingsPayload::try_from_json(payload)?;
    let settings = OsEntropySettings::try_new(OsEntropySettingsConstructorParams {
        min_draw_byte_length: params.min_draw_byte_length,
        max_draw_byte_length: params.max_draw_byte_length,
    })?;
    Ok(AdmitOsEntropySettingsSuccessReturn { settings })
}
