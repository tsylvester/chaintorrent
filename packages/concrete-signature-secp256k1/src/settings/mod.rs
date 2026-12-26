//! Zero-setting configuration admission refusing extra configuration keys for deterministic `RFC 6979` `secp256k1` over [`signature_port::declaration`].
//!
//! This leaf settings-admission folder sits at the entry of `concrete-signature-secp256k1` with zero `entropy-port`, algebraic-capability, process-boundary, or vendor cryptographic dependencies, admitting solely an empty JSON object (`{}`) at the untrusted `serde_json::Value` configuration boundary and refusing every non-object document or extra key as a distinct pre-fold configuration refusal separate from `SignatureFamilyError` and runtime value refusals (`CR-03`, `X33`).
//! Deterministic `RFC 6979` `secp256k1` carries zero runtime knobs, zero injected randomness (`SignatureCollaboratorSet::None`), zero address derivation, zero public-key recovery, and zero `pq_key_commitment` rotation or `Chain_PQ` migration authority (`Base` chain and claim-voucher scoping only), so forbidding extra configuration keys prevents callers from attempting to inject entropy collaborators, enable forbidden recovery or rotation authority, or weaken explicit-nonce replay rules via settings (`CR-03`, `X33`).
//! Error diagnostics cap recorded key names (`MAX_REPORTED_EXTRA_KEYS` and `MAX_REPORTED_EXTRA_KEY_BYTES`) and discard all JSON field values without descending into nested values so untrusted configuration documents cannot cause unbounded allocation or leak arbitrary payload bytes into logs or errors while preserving deterministic sorted key reporting even if `serde_json` `preserve_order` feature unification is active.
//!
//! Requirements:
//! - `CR-03@v2`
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
//! - `BRANCH-ADMIT-SECP256K1-SETTINGS-SUCCESS@v2`: Condition: untrusted `payload: serde_json::Value` narrows cleanly through `Secp256k1SettingsDocument::try_from` as an empty JSON object `{}`.
//!   Decision: constructs `Secp256k1Settings` bound to `SignatureIdentifier::Secp256k1` and `SignatureCollaboratorSet::None` with zero production defaults and zero injected ports (`CR-03`, `X33`).
//!   Dependency: `Secp256k1SettingsDocument::try_from`.
//!   Outcome: returns `Ok(AdmitSecp256k1SettingsSuccessReturn { settings })`.
//! - `BRANCH-ADMIT-SECP256K1-SETTINGS-CONFIGURATION-REFUSAL@v2`: Condition: `Secp256k1SettingsDocument::try_from(payload)` refuses a non-object JSON value or a JSON object carrying one or more extra keys.
//!   Decision: surfaces the distinct pre-fold configuration refusal unchanged without converting it into a family error or runtime value refusal (`CR-03`, `X33`).
//!   Dependency: `Secp256k1SettingsDocument::try_from`.
//!   Outcome: returns `Err(error)` carrying the intact `Secp256k1SettingsError` (`NonObjectDocument` or `UnexpectedKeys`).

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;

use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};

pub use self::interface::{
    AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsErrorReturn, AdmitSecp256k1SettingsFn,
    AdmitSecp256k1SettingsParams, AdmitSecp256k1SettingsReturn,
    AdmitSecp256k1SettingsSuccessReturn, MAX_REPORTED_EXTRA_KEY_BYTES, MAX_REPORTED_EXTRA_KEYS,
    Secp256k1Settings, Secp256k1SettingsDocument, Secp256k1SettingsError,
    Secp256k1SettingsNonObjectKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    MalformedSecp256k1SettingsStrategy, Secp256k1SettingsFuzzRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitSecp256k1SettingsDepsOverrides, AdmitSecp256k1SettingsParamsOverrides,
    AdmitSecp256k1SettingsSuccessReturnOverrides, Secp256k1SettingsDocumentCorruptions,
    Secp256k1SettingsDocumentOverrides, Secp256k1SettingsFuzzRegressionCaseOverrides,
    Secp256k1SettingsOverrides, arb_malformed_secp256k1_settings,
    build_admit_secp256k1_settings_deps, build_admit_secp256k1_settings_params,
    build_admit_secp256k1_settings_success_return, build_secp256k1_settings,
    build_secp256k1_settings_document, build_secp256k1_settings_fuzz_regression_case,
    invalidate_secp256k1_settings_document, mock_admit_secp256k1_settings,
};

impl Secp256k1SettingsNonObjectKind {
    /// Complete closed array of all five non-object JSON value-kind variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Total canonical lowercase snake-case spelling for this non-object JSON value kind (`CR-03`, `X33`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
        }
    }
}

fn truncate_extra_key(key: &str) -> &str {
    if key.len() <= MAX_REPORTED_EXTRA_KEY_BYTES {
        return key;
    }
    let boundary = key.floor_char_boundary(MAX_REPORTED_EXTRA_KEY_BYTES);
    key.get(..boundary).unwrap_or("")
}

fn collect_bounded_reported_keys(
    map: serde_json::Map<String, serde_json::Value>,
) -> BTreeSet<String> {
    let mut reported_keys = BTreeSet::new();
    for (key, value) in map {
        drop(value);
        let bounded = truncate_extra_key(&key);
        if reported_keys.len() < MAX_REPORTED_EXTRA_KEYS {
            reported_keys.insert(bounded.to_owned());
        } else if let Some(largest) = reported_keys.last()
            && bounded < largest.as_str()
            && !reported_keys.contains(bounded)
        {
            let _ = reported_keys.pop_last();
            reported_keys.insert(bounded.to_owned());
        }
    }
    reported_keys
}

impl TryFrom<serde_json::Value> for Secp256k1SettingsDocument {
    type Error = Secp256k1SettingsError;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        match value {
            serde_json::Value::Null => Err(Secp256k1SettingsError::NonObjectDocument {
                member_identifier: SignatureIdentifier::Secp256k1,
                actual_kind: Secp256k1SettingsNonObjectKind::Null,
            }),
            serde_json::Value::Bool(_) => Err(Secp256k1SettingsError::NonObjectDocument {
                member_identifier: SignatureIdentifier::Secp256k1,
                actual_kind: Secp256k1SettingsNonObjectKind::Bool,
            }),
            serde_json::Value::Number(_) => Err(Secp256k1SettingsError::NonObjectDocument {
                member_identifier: SignatureIdentifier::Secp256k1,
                actual_kind: Secp256k1SettingsNonObjectKind::Number,
            }),
            serde_json::Value::String(_) => Err(Secp256k1SettingsError::NonObjectDocument {
                member_identifier: SignatureIdentifier::Secp256k1,
                actual_kind: Secp256k1SettingsNonObjectKind::String,
            }),
            serde_json::Value::Array(_) => Err(Secp256k1SettingsError::NonObjectDocument {
                member_identifier: SignatureIdentifier::Secp256k1,
                actual_kind: Secp256k1SettingsNonObjectKind::Array,
            }),
            serde_json::Value::Object(map) => match NonZeroUsize::new(map.len()) {
                None => Ok(Self { _admitted: () }),
                Some(extra_key_count) => Err(Secp256k1SettingsError::UnexpectedKeys {
                    member_identifier: SignatureIdentifier::Secp256k1,
                    extra_key_count,
                    reported_keys: collect_bounded_reported_keys(map),
                }),
            },
        }
    }
}

impl Secp256k1Settings {
    /// Projects the fixed [`SignatureIdentifier::Secp256k1`] member identifier established at boundary admission (`CR-03`, `X33`).
    #[must_use]
    pub const fn member_identifier(self) -> SignatureIdentifier {
        self.member_identifier
    }

    /// Projects the fixed [`SignatureCollaboratorSet::None`] deterministic collaborator profile established at boundary admission (`CR-03`, `X33`).
    #[must_use]
    pub const fn collaborator_set(self) -> SignatureCollaboratorSet {
        self.collaborator_set
    }
}

impl fmt::Display for Secp256k1SettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonObjectDocument {
                member_identifier,
                actual_kind,
            } => write!(
                formatter,
                "{} settings document must be an empty JSON object {{}}, got {}",
                member_identifier.name(),
                actual_kind.name(),
            ),
            Self::UnexpectedKeys {
                member_identifier,
                extra_key_count,
                reported_keys,
            } => {
                write!(
                    formatter,
                    "{} settings document refuses {extra_key_count} unexpected key(s) [",
                    member_identifier.name(),
                )?;
                for (index, key) in reported_keys.iter().enumerate() {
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

impl Error for Secp256k1SettingsError {}

/// Admits an untrusted `serde_json::Value` configuration document for deterministic `RFC 6979` `secp256k1`, accepting solely an empty JSON object `{}` and refusing every non-object document or extra key as a distinct pre-fold [`Secp256k1SettingsError`] (`CR-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, X33, BRANCH-ADMIT-SECP256K1-SETTINGS-SUCCESS, BRANCH-ADMIT-SECP256K1-SETTINGS-CONFIGURATION-REFUSAL
/// // Contract: admit_secp256k1_settings admits {} into Secp256k1Settings bound to SignatureIdentifier::Secp256k1 and SignatureCollaboratorSet::None, and surfaces Secp256k1SettingsError intact for non-object or extra-key JSON documents.
/// // Arrange: fieldless AdmitSecp256k1SettingsDeps {} and AdmitSecp256k1SettingsParams {} alongside {}, false, and {"allow_recovery": true}.
/// // Act: invoke admit_secp256k1_settings over each JSON document.
/// // Assert: {} returns Ok with Secp256k1 and None, false returns Err(NonObjectDocument { Secp256k1, Bool }), and {"allow_recovery": true} returns Err(UnexpectedKeys { Secp256k1, 1, {"allow_recovery"} }).
/// use std::collections::BTreeSet;
/// use std::num::NonZeroUsize;
///
/// use concrete_signature_secp256k1::settings::{
///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
///     Secp256k1SettingsNonObjectKind, admit_secp256k1_settings,
/// };
/// use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};
///
/// // Arrange
/// let deps = AdmitSecp256k1SettingsDeps {};
/// let params = AdmitSecp256k1SettingsParams {};
///
/// // Act
/// let admitted = admit_secp256k1_settings(&deps, params, serde_json::json!({}))?;
/// let refused_bool = admit_secp256k1_settings(&deps, params, serde_json::Value::Bool(false));
/// let refused_extra =
///     admit_secp256k1_settings(&deps, params, serde_json::json!({ "allow_recovery": true }));
///
/// // Assert
/// assert_eq!(admitted.settings.member_identifier(), SignatureIdentifier::Secp256k1);
/// assert_eq!(admitted.settings.collaborator_set(), SignatureCollaboratorSet::None);
/// assert_eq!(
///     refused_bool,
///     Err(Secp256k1SettingsError::NonObjectDocument {
///         member_identifier: SignatureIdentifier::Secp256k1,
///         actual_kind: Secp256k1SettingsNonObjectKind::Bool,
///     }),
/// );
/// assert_eq!(
///     refused_extra,
///     Err(Secp256k1SettingsError::UnexpectedKeys {
///         member_identifier: SignatureIdentifier::Secp256k1,
///         extra_key_count: NonZeroUsize::MIN,
///         reported_keys: BTreeSet::from(["allow_recovery".to_owned()]),
///     }),
/// );
/// # Ok::<(), Secp256k1SettingsError>(())
/// ```
pub fn admit_secp256k1_settings(
    deps: &AdmitSecp256k1SettingsDeps,
    params: AdmitSecp256k1SettingsParams,
    payload: serde_json::Value,
) -> AdmitSecp256k1SettingsReturn {
    let AdmitSecp256k1SettingsDeps {} = *deps;
    let AdmitSecp256k1SettingsParams {} = params;

    match Secp256k1SettingsDocument::try_from(payload) {
        Ok(Secp256k1SettingsDocument { _admitted: () }) => {
            let settings = Secp256k1Settings {
                member_identifier: SignatureIdentifier::Secp256k1,
                collaborator_set: SignatureCollaboratorSet::None,
            };
            tracing::debug!(
                member_identifier = settings.member_identifier().name(),
                collaborator_set = settings.collaborator_set().name(),
                "admitted empty-object secp256k1 settings document"
            );
            Ok(AdmitSecp256k1SettingsSuccessReturn { settings })
        }
        Err(error) => {
            match &error {
                Secp256k1SettingsError::NonObjectDocument {
                    member_identifier,
                    actual_kind,
                } => {
                    tracing::warn!(
                        member_identifier = member_identifier.name(),
                        actual_kind = actual_kind.name(),
                        disposition = "non_object_document",
                        "refused non-object secp256k1 settings document"
                    );
                }
                Secp256k1SettingsError::UnexpectedKeys {
                    member_identifier,
                    extra_key_count,
                    reported_keys,
                } => {
                    tracing::warn!(
                        member_identifier = member_identifier.name(),
                        extra_key_count = extra_key_count.get(),
                        reported_key_count = reported_keys.len(),
                        disposition = "unexpected_keys",
                        "refused secp256k1 settings document carrying extra keys"
                    );
                }
            }
            Err(error)
        }
    }
}
