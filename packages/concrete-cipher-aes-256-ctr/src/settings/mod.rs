//! Strict zero-setting configuration admission refusing extra configuration keys for `AES-256-CTR` payload-cipher concrete over [`cipher_port::declaration`].
//!
//! This leaf folder of `concrete-cipher-aes-256-ctr` enforces fail-closed pre-fold configuration intake for `CipherIdentifier::Aes256Ctr` from [`cipher_port::declaration`] with zero sibling-folder, vendor-cipher, or process-boundary dependencies.
//! Because `AES-256-CTR` key length (`32` bytes), block size (`16` bytes), disjoint `64/64` counter layout (`CounterLayout::SixtyFourIvSixtyFour`, refusing `96/32`), and `2^68` addressable-byte bounds are fixed by `CR-01` and [`cipher_port::declaration`], this concrete declares zero operational settings; admitting only an empty JSON object (`{}`) and refusing every non-object value or extra key prevents silently ignored operator overrides from masking configuration errors.
//!
//! Requirements:
//! - `CR-01`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed-set untrusted JSON value classifier `UnexpectedJsonValueKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), declaring variants `Null`, `Boolean`, `Number`, `Text`, and `Array` in strictly ascending derived `Ord` order, exposing `ALL: [Self; 5]` in that order and total lowercase snake-case `const fn name(self) -> &'static str` (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`), so non-object configuration refusals carry a typed closed-set identifier rather than text or raw untrusted JSON values.
//! - Four-slot validating standalone settings-admission signature and owned types (`interface.rs`):
//!   - `AdmitSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless collaborator struct because zero-setting admission is a pure synchronous in-memory check calling no ports or inner families.
//!   - `AdmitSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless params struct; this folder binds `CipherIdentifier::Aes256Ctr` directly rather than branching on a caller-supplied `CipherIdentifier`, so adding further cipher concrete packages requires zero edits to this package.
//!   - `AdmitSettingsPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): narrowed boundary payload target representing an admitted empty JSON object (`{}`), implementing `TryFrom<serde_json::Value>` (`type Error = Aes256CtrSettingsRefusal`) as the single source of truth for untrusted JSON shape narrowing.
//!   - `Aes256CtrSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): admitted zero-setting value object holding private `member: CipherIdentifier` fixed to `CipherIdentifier::Aes256Ctr` with zero `Default` implementation and zero public constructors outside `admit_settings`, exposing `const fn member(&self) -> CipherIdentifier`, so downstream `declaration` and `concrete` folders receive settings exclusively through pre-fold admission.
//!   - `AdmitSettingsSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): named success arm `{ pub settings: Aes256CtrSettings }`.
//!   - `AdmitSettingsErrorReturn`: named alias `Aes256CtrSettingsRefusal`.
//!   - `AdmitSettingsReturn`: named two-arm outcome `Result<AdmitSettingsSuccessReturn, AdmitSettingsErrorReturn>`.
//!   - `AdmitSettingsFn`: named validating function alias `fn(&AdmitSettingsDeps, AdmitSettingsParams, serde_json::Value) -> AdmitSettingsReturn`.
//!   - Primary exported function `admit_settings(deps: &AdmitSettingsDeps, params: AdmitSettingsParams, payload: serde_json::Value) -> AdmitSettingsReturn`: narrows `payload` via `AdmitSettingsPayload::try_from` on entry and returns either `Ok(AdmitSettingsSuccessReturn { settings })` or the distinct pre-fold configuration refusal intact.
//! - Distinct pre-fold configuration refusal error `Aes256CtrSettingsRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles, separate from both the family error `CipherError` and the runtime concrete member error `Aes256CtrError` because settings admission runs before the DAG fold and member construction):
//!   - `NonObjectDocument { member: CipherIdentifier, actual_kind: UnexpectedJsonValueKind }`: untrusted configuration value is not a JSON object; carries only the member identifier and closed-set `UnexpectedJsonValueKind` and discards the raw JSON value so secret material cannot enter errors or diagnostics.
//!   - `UnexpectedKeys { member: CipherIdentifier, unexpected_keys: BTreeSet<String> }`: untrusted configuration JSON object carries one or more extra keys even though `CipherIdentifier::Aes256Ctr` declares zero configurable settings; retains only key names in deterministic ascending `BTreeSet<String>` order (independent of `serde_json` map-ordering features) and discards every JSON value so raw secret material cannot enter errors or diagnostics.
//!   - Exposes `const fn member(&self) -> CipherIdentifier` returning the bound `CipherIdentifier` across every variant via exhaustive `match`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for every owned struct: `AdmitSettingsDepsOverrides` / `build_admit_settings_deps`, `AdmitSettingsParamsOverrides` / `build_admit_settings_params`, `AdmitSettingsPayloadOverrides` / `build_admit_settings_payload`, `Aes256CtrSettingsOverrides` / `build_aes_256_ctr_settings` (producing a valid `Aes256CtrSettings` through `admit_settings` over `{}`), and `AdmitSettingsSuccessReturnOverrides` / `build_admit_settings_success_return`.
//!   - Untrusted boundary payload invalidator `AdmitSettingsPayloadCorruptions` (`#[derive(Default)]`, `{ pub replacement_document: Option<serde_json::Value>, pub extra_entries: Option<BTreeMap<String, serde_json::Value>> }`) and `invalidate_admit_settings_payload(corruptions: AdmitSettingsPayloadCorruptions) -> serde_json::Value`, plus empty-object document helper `build_empty_settings_document() -> serde_json::Value`.
//!   - Function mock `mock_admit_settings` implementing `AdmitSettingsFn` with identical signature and zero extra parameters, returning `Ok(build_admit_settings_success_return(Default::default()))`.
//!   - Shrinking malformed-settings `proptest` generator `arb_malformed_settings_document() -> MalformedSettingsDocumentStrategy` (naming `pub type MalformedSettingsDocumentStrategy = proptest::strategy::BoxedStrategy<serde_json::Value>;` in `interface.rs` behind `#[cfg(any(test, feature = "test-support"))]`) generating every non-object `UnexpectedJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`) and non-empty JSON objects with one or more extra keys (empty key, cipher-parameter-like keys, Unicode keys, multi-key objects, and nested secret-like values), with `FileFailurePersistence::SourceParallel("proptest-regressions")` and persisted `SettingsRegressionCase` fixtures replayed before seeded samples.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-cipher-aes-256-ctr/fuzz` (`fuzz/Cargo.toml`) configuring bounded maximum input length and run count/duration, exercising only the public and `test-support` surface (`admit_settings` and `AdmitSettingsPayload::try_from` over parsed `serde_json::Value` documents seeded from `arb_malformed_settings_document`), with every reduced failing input persisted as a `SettingsRegressionCase` fixture replayed by `src/settings/test.rs` (`CR-01`).
//!
//! Branches (`UnexpectedJsonValueKind::name`):
//! - `BRANCH-JSON-VALUE-KIND-NAME`: Condition: any closed variant of `UnexpectedJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`) with zero wildcard arms.
//!   Dependency: none.
//!   Outcome: returns the exact `&'static str` spelling.
//!
//! Branches (`Aes256CtrSettings::member`, `Aes256CtrSettingsRefusal::member`):
//! - `BRANCH-SETTINGS-MEMBER-ACCESSOR`: Condition: an admitted `Aes256CtrSettings` value or an `Aes256CtrSettingsRefusal` (`NonObjectDocument` or `UnexpectedKeys`) is queried via `member(&self)`.
//!   Decision: returns the private `member` field of `Aes256CtrSettings` or exhaustively matches both variants of `Aes256CtrSettingsRefusal` to return their bound `member: CipherIdentifier`.
//!   Dependency: none.
//!   Outcome: returns `CipherIdentifier::Aes256Ctr` as a typed closed-set identifier.
//!
//! Branches (`AdmitSettingsPayload::try_from`):
//! - `BRANCH-PAYLOAD-ADMIT-EMPTY-OBJECT`: Condition: untrusted `serde_json::Value` is `serde_json::Value::Object(entries)` with `entries.is_empty()`.
//!   Decision: boundary narrowing guard verifies the JSON value is an object containing zero keys and narrows it to `AdmitSettingsPayload`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AdmitSettingsPayload {})`.
//! - `BRANCH-PAYLOAD-REFUSE-NON-OBJECT`: Condition: untrusted `serde_json::Value` is `Null`, `Bool(_)`, `Number(_)`, `String(_)`, or `Array(_)`.
//!   Decision: exhaustive `match` over `serde_json::Value` classifies the non-object JSON value into `UnexpectedJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`), discards the untrusted JSON value so raw payload or secret bytes never enter diagnostics, and fails closed.
//!   Dependency: none.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::NonObjectDocument { member: CipherIdentifier::Aes256Ctr, actual_kind })`.
//! - `BRANCH-PAYLOAD-REFUSE-EXTRA-KEYS`: Condition: untrusted `serde_json::Value` is `serde_json::Value::Object(entries)` with `!entries.is_empty()`.
//!   Decision: boundary narrowing guard refuses extra configuration keys because `CipherIdentifier::Aes256Ctr` declares zero configurable settings, collects all present key names into a deterministic ascending `BTreeSet<String>` (independent of `serde_json` map-ordering features), and drops every JSON value so raw secret material cannot enter the refusal.
//!   Dependency: none.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::UnexpectedKeys { member: CipherIdentifier::Aes256Ctr, unexpected_keys })`.
//!
//! Branches (`admit_settings`):
//! - `BRANCH-ADMIT-EMPTY-SETTINGS`: Condition: `AdmitSettingsPayload::try_from(payload)` returns `Ok(AdmitSettingsPayload {})` for an empty JSON object `{}` with `deps: &AdmitSettingsDeps` and `params: AdmitSettingsParams`.
//!   Decision: entry boundary guard succeeds; `admit_settings` constructs the private-field `Aes256CtrSettings` bound to `CipherIdentifier::Aes256Ctr` with zero hidden defaults and zero external collaborator calls.
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Ok(AdmitSettingsSuccessReturn { settings })` where `settings.member() == CipherIdentifier::Aes256Ctr`.
//! - `BRANCH-REFUSE-NON-OBJECT-SETTINGS`: Condition: `AdmitSettingsPayload::try_from(payload)` returns `Err(Aes256CtrSettingsRefusal::NonObjectDocument { member, actual_kind })` for any non-object JSON value (`null`, boolean, number, string, or array).
//!   Decision: entry boundary guard fails closed and `admit_settings` propagates the distinct pre-fold configuration refusal unchanged without constructing `Aes256CtrSettings`.
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::NonObjectDocument { member: CipherIdentifier::Aes256Ctr, actual_kind })`.
//! - `BRANCH-REFUSE-EXTRA-KEYS-SETTINGS`: Condition: `AdmitSettingsPayload::try_from(payload)` returns `Err(Aes256CtrSettingsRefusal::UnexpectedKeys { member, unexpected_keys })` for any JSON object carrying one or more extra configuration keys.
//!   Decision: entry boundary guard fails closed and `admit_settings` propagates the distinct pre-fold configuration refusal unchanged with deterministic sorted `unexpected_keys` and zero JSON values.
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::UnexpectedKeys { member: CipherIdentifier::Aes256Ctr, unexpected_keys })`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use cipher_port::declaration::CipherIdentifier;

pub use self::interface::{
    AdmitSettingsDeps, AdmitSettingsErrorReturn, AdmitSettingsFn, AdmitSettingsParams,
    AdmitSettingsPayload, AdmitSettingsReturn, AdmitSettingsSuccessReturn, Aes256CtrSettings,
    Aes256CtrSettingsRefusal, UnexpectedJsonValueKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{MalformedSettingsDocumentStrategy, SettingsRegressionCase};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, AdmitSettingsPayloadCorruptions,
    AdmitSettingsPayloadOverrides, AdmitSettingsSuccessReturnOverrides, Aes256CtrSettingsOverrides,
    SETTINGS_REGRESSION_CASES, SettingsRegressionCaseOverrides, arb_malformed_settings_document,
    build_admit_settings_deps, build_admit_settings_params, build_admit_settings_payload,
    build_admit_settings_success_return, build_aes_256_ctr_settings, build_empty_settings_document,
    build_settings_regression_case, invalidate_admit_settings_payload, mock_admit_settings,
};

impl UnexpectedJsonValueKind {
    /// Complete ordered array of all five closed non-object JSON value kinds in strictly ascending
    /// derived `Ord` order (`CR-01`).
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Boolean,
        Self::Number,
        Self::Text,
        Self::Array,
    ];

    /// Total canonical lowercase snake-case spelling for this closed non-object JSON value kind
    /// (`CR-01`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Number => "number",
            Self::Text => "text",
            Self::Array => "array",
        }
    }
}

impl Aes256CtrSettings {
    /// Returns the bound [`CipherIdentifier::Aes256Ctr`] member identifier (`CR-01`).
    #[must_use]
    pub const fn member(&self) -> CipherIdentifier {
        self.member
    }
}

impl Aes256CtrSettingsRefusal {
    /// Returns the bound [`CipherIdentifier`] across every refusal variant (`CR-01`).
    #[must_use]
    pub const fn member(&self) -> CipherIdentifier {
        match self {
            Self::NonObjectDocument {
                member,
                actual_kind: _,
            }
            | Self::UnexpectedKeys {
                member,
                unexpected_keys: _,
            } => *member,
        }
    }
}

impl fmt::Display for Aes256CtrSettingsRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonObjectDocument {
                member,
                actual_kind,
            } => write!(
                formatter,
                "{} settings configuration must be an empty JSON object {{}}, got {}",
                member.name(),
                actual_kind.name(),
            ),
            Self::UnexpectedKeys {
                member,
                unexpected_keys,
            } => {
                write!(
                    formatter,
                    "{} settings configuration refuses unexpected keys [",
                    member.name(),
                )?;
                for (index, key) in unexpected_keys.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(key)?;
                }
                formatter.write_str("]")
            }
        }
    }
}

impl Error for Aes256CtrSettingsRefusal {}

impl TryFrom<serde_json::Value> for AdmitSettingsPayload {
    type Error = Aes256CtrSettingsRefusal;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        match value {
            serde_json::Value::Null => Err(Aes256CtrSettingsRefusal::NonObjectDocument {
                member: CipherIdentifier::Aes256Ctr,
                actual_kind: UnexpectedJsonValueKind::Null,
            }),
            serde_json::Value::Bool(_) => Err(Aes256CtrSettingsRefusal::NonObjectDocument {
                member: CipherIdentifier::Aes256Ctr,
                actual_kind: UnexpectedJsonValueKind::Boolean,
            }),
            serde_json::Value::Number(_) => Err(Aes256CtrSettingsRefusal::NonObjectDocument {
                member: CipherIdentifier::Aes256Ctr,
                actual_kind: UnexpectedJsonValueKind::Number,
            }),
            serde_json::Value::String(_) => Err(Aes256CtrSettingsRefusal::NonObjectDocument {
                member: CipherIdentifier::Aes256Ctr,
                actual_kind: UnexpectedJsonValueKind::Text,
            }),
            serde_json::Value::Array(_) => Err(Aes256CtrSettingsRefusal::NonObjectDocument {
                member: CipherIdentifier::Aes256Ctr,
                actual_kind: UnexpectedJsonValueKind::Array,
            }),
            serde_json::Value::Object(entries) => {
                if entries.is_empty() {
                    Ok(Self {})
                } else {
                    let unexpected_keys: BTreeSet<String> =
                        entries.into_iter().map(|(key, _value)| key).collect();
                    Err(Aes256CtrSettingsRefusal::UnexpectedKeys {
                        member: CipherIdentifier::Aes256Ctr,
                        unexpected_keys,
                    })
                }
            }
        }
    }
}

/// Validates an untrusted [`serde_json::Value`] configuration document for
/// [`CipherIdentifier::Aes256Ctr`], narrowing through [`AdmitSettingsPayload::try_from`] on entry
/// to admit exclusively an empty JSON object (`{}`) and refuse every non-object value or extra
/// configuration key with a distinct pre-fold [`Aes256CtrSettingsRefusal`] (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-ADMIT-EMPTY-SETTINGS, BRANCH-REFUSE-NON-OBJECT-SETTINGS, BRANCH-REFUSE-EXTRA-KEYS-SETTINGS
/// // Contract: admit_settings admits {} into Aes256CtrSettings bound to CipherIdentifier::Aes256Ctr, refuses non-object JSON values with NonObjectDocument, and refuses non-empty JSON objects with UnexpectedKeys.
/// // Arrange: fieldless AdmitSettingsDeps and AdmitSettingsParams alongside {}, null, and {"key_bytes": 32}.
/// // Act: invoke admit_settings on all three JSON documents.
/// // Assert: {} returns Ok with member() == CipherIdentifier::Aes256Ctr, null returns NonObjectDocument(Null), and {"key_bytes": 32} returns UnexpectedKeys({"key_bytes"}).
/// use std::collections::BTreeSet;
///
/// use cipher_port::declaration::CipherIdentifier;
/// use concrete_cipher_aes_256_ctr::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, Aes256CtrSettingsRefusal, UnexpectedJsonValueKind,
///     admit_settings,
/// };
///
/// // Arrange
/// let deps = AdmitSettingsDeps {};
/// let params = AdmitSettingsParams {};
///
/// // Act
/// let ok = admit_settings(&deps, params, serde_json::json!({}))?;
/// let non_obj = admit_settings(&deps, params, serde_json::Value::Null);
/// let extra = admit_settings(&deps, params, serde_json::json!({ "key_bytes": 32 }));
///
/// // Assert
/// assert_eq!(ok.settings.member(), CipherIdentifier::Aes256Ctr);
/// assert_eq!(
///     non_obj,
///     Err(Aes256CtrSettingsRefusal::NonObjectDocument {
///         member: CipherIdentifier::Aes256Ctr,
///         actual_kind: UnexpectedJsonValueKind::Null,
///     })
/// );
/// assert_eq!(
///     extra,
///     Err(Aes256CtrSettingsRefusal::UnexpectedKeys {
///         member: CipherIdentifier::Aes256Ctr,
///         unexpected_keys: BTreeSet::from([String::from("key_bytes")]),
///     })
/// );
/// # Ok::<(), Aes256CtrSettingsRefusal>(())
/// ```
pub fn admit_settings(
    deps: &AdmitSettingsDeps,
    params: AdmitSettingsParams,
    payload: serde_json::Value,
) -> AdmitSettingsReturn {
    let AdmitSettingsDeps {} = *deps;
    let AdmitSettingsParams {} = params;
    let AdmitSettingsPayload {} = AdmitSettingsPayload::try_from(payload)?;
    Ok(AdmitSettingsSuccessReturn {
        settings: Aes256CtrSettings {
            member: CipherIdentifier::Aes256Ctr,
        },
    })
}

const _: AdmitSettingsFn = admit_settings;
