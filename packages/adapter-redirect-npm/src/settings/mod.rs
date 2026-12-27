//! Holder-scoped `.npmrc` target bounds, loopback port bounds, backup-policy and passthrough limits, and call-deadline configuration admission for `adapter-redirect-npm` over [`redirect_port::declaration`] (`fuzz/fuzz_targets/settings.rs`).
//!
//! This leaf folder of `adapter-redirect-npm` owns pre-fold operational configuration admission for `RedirectIdentifier::Npm`, narrowing untrusted raw JSON byte slices and `serde_json::Value` documents into validated, immutable value objects before the DAG fold constructs the adapter.
//! Every admission refusal is returned as the distinct pre-fold configuration refusal `NpmRedirectSettingsError`, separate from `redirect-port` family errors and runtime value refusals, with zero filesystem access, zero OS handles, and zero hidden production defaults.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-07`
//! - `IC-06`
//!
//! Architectural surface and owned types:
//! - Schema, intake, and operational bound constants:
//!   - `NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1` (`1_u16`): declared configuration document schema version; additive versions are admitted explicitly and any undeclared version is refused as a configuration refusal.
//!   - `MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES` (`16_384_usize`): pre-parse UTF-8 byte ceiling enforced on untrusted JSON byte slices before UTF-8 decoding or `serde_json` parsing so oversized inputs fail closed without unbounded allocation.
//!   - `MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH` (`4_usize`): maximum JSON container nesting depth enforced ahead of field narrowing so adversarially nested `serde_json::Value` documents fail closed without stack exhaustion.
//!   - `MIN_NPMRC_PATH_BYTES` (`1_usize`) and `MAX_NPMRC_PATH_BYTES` (`4_096_usize`): UTF-8 byte-length bounds on holder-scoped `.npmrc` root prefixes.
//!   - `MIN_NPMRC_FILE_BYTES` (`1_024_u64`), `MAX_NPMRC_FILE_BYTES` (`1_048_576_u64`), and `DEFAULT_MAX_NPMRC_FILE_BYTES` (`262_144_u64`): bounded `.npmrc` read/write byte ceiling protecting pre-mutation backup and rewrite buffers against unbounded host files.
//!   - `DEFAULT_MIN_LOOPBACK_PORT` (`MIN_REDIRECT_LOOPBACK_PORT`, `1_024_u16`) and `DEFAULT_MAX_LOOPBACK_PORT` (`MAX_REDIRECT_LOOPBACK_PORT`, `65_535_u16`): unprivileged loopback port range defaults derived from [`redirect_port::declaration`].
//!   - `DEFAULT_BACKUP_POLICY` (`RedirectBackupPolicy::FailClosedOnConfigDrift`) and `DEFAULT_MAX_PASSTHROUGH_SCOPES` (`MAX_PASSTHROUGH_SCOPE_COUNT`, `256_u16`): fail-closed drift default and scoped/private passthrough rule ceiling aligned with [`redirect_port::declaration`].
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100_u64`), `MAX_CALL_DEADLINE_MILLIS` (`60_000_u64`), `DEFAULT_APPLY_DEADLINE_MILLIS` (`5_000_u64`), `DEFAULT_RESTORE_DEADLINE_MILLIS` (`5_000_u64`), `DEFAULT_FINALIZE_DEADLINE_MILLIS` (`2_000_u64`), and `DEFAULT_OBSERVE_DEADLINE_MILLIS` (`2_000_u64`): explicit non-zero process-boundary call-deadline bounds and shipped defaults so no adapter operation waits without a deadline.
//! - Closed refusal and field-identifier classifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in variant declaration order and total `const fn name(self) -> &'static str`:
//!   - `NpmrcPathRefusalReason` (`Empty`, `ExceedsMaxBytes`, `ContainsNulByte`, `NotAbsolute`, `ContainsParentTraversal`) classifying why a holder-scoped `.npmrc` root prefix fails boundary admission without echoing untrusted path content verbatim into error variants.
//!   - `NpmRedirectSettingsField` (`SchemaVersion`, `AllowedScopes`, `AllowedTargetBindings`, `UserNpmrcRootPrefix`, `WorkspaceRootPrefix`, `MaxNpmrcFileBytes`, `MinLoopbackPort`, `MaxLoopbackPort`, `DefaultBackupPolicy`, `AllowedBackupPolicies`, `MaxPassthroughScopes`, `ApplyDeadlineMillis`, `RestoreDeadlineMillis`, `FinalizeDeadlineMillis`, `ObserveDeadlineMillis`) typing every declared configuration key in refusals without holding closed-set field names as raw `&'static str`.
//!   - `NpmRedirectJsonValueKind` (`String`, `StringArray`, `UnsignedInteger`) typing expected JSON value kinds in type-mismatch refusals without holding closed-set type names as raw `&'static str`.
//! - Validated operational value objects (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   - `NpmrcTargetBounds` holding private `allowed_scopes: BTreeSet<RedirectScope>`, `allowed_target_bindings: BTreeSet<RedirectTargetBindingKind>`, `user_npmrc_root_prefix: Option<String>`, `workspace_root_prefix: Option<String>`, and `max_npmrc_file_bytes: u64`.
//!     Constructed via `NpmrcTargetBounds::try_new(params: NpmrcTargetBoundsParams) -> NpmrcTargetBoundsReturn`, requiring non-empty scope and target-binding sets, compatibility of every admitted `RedirectScope` with at least one admitted `RedirectTargetBindingKind` via `RedirectScope::admits_target_binding_kind`, a traversal-free absolute `user_npmrc_root_prefix` whenever `RedirectTargetBindingKind::UserConfig` is admitted, a traversal-free absolute `workspace_root_prefix` whenever `RedirectTargetBindingKind::DirectoryRootCommitted` is admitted, and `max_npmrc_file_bytes` within `MIN_NPMRC_FILE_BYTES..=MAX_NPMRC_FILE_BYTES`.
//!     Rationale: requiring explicit holder-scoped root prefixes per admitted binding kind with no hidden global filesystem default enforces least authority across user, project, workspace, proxy, and custom-registry `.npmrc` targets (`SI-07`, `IC-06`, `XA-01`).
//!     Exposes getters and `admits_scope_and_binding(&self, scope: RedirectScope, binding_kind: RedirectTargetBindingKind) -> bool`.
//!   - `NpmLoopbackPortBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding private `min_port: RedirectLoopbackPort` and `max_port: RedirectLoopbackPort` from [`redirect_port::declaration`] with `min_port.get() <= max_port.get()`.
//!     Constructed via `NpmLoopbackPortBounds::try_new(params: NpmLoopbackPortBoundsParams) -> NpmLoopbackPortBoundsReturn` and exposing `min_port(self) -> RedirectLoopbackPort`, `max_port(self) -> RedirectLoopbackPort`, and `contains(self, port: RedirectLoopbackPort) -> bool`.
//!   - `NpmBackupAndPassthroughBounds` holding private `default_backup_policy: RedirectBackupPolicy`, `allowed_backup_policies: BTreeSet<RedirectBackupPolicy>`, and `max_passthrough_scopes: RedirectPassthroughCount` from [`redirect_port::declaration`].
//!     Constructed via `NpmBackupAndPassthroughBounds::try_new(params: NpmBackupAndPassthroughBoundsParams) -> NpmBackupAndPassthroughBoundsReturn`, requiring non-empty `allowed_backup_policies` containing `default_backup_policy`, and exposing getters, `admits_backup_policy(&self, policy: RedirectBackupPolicy) -> bool`, and `admits_passthrough_count(&self, count: RedirectPassthroughCount) -> bool`.
//!   - `NpmRedirectCallDeadlines` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding private `apply_deadline_millis: u64`, `restore_deadline_millis: u64`, `finalize_deadline_millis: u64`, and `observe_deadline_millis: u64`, each bounded to `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!     Constructed via `NpmRedirectCallDeadlines::try_new(params: NpmRedirectCallDeadlinesParams) -> NpmRedirectCallDeadlinesReturn` and exposing millisecond and `std::time::Duration` getters (`apply_deadline`, `restore_deadline`, `finalize_deadline`, `observe_deadline`).
//!   - `NpmRedirectSettings` holding private `schema_version: u16`, `target_bounds: NpmrcTargetBounds`, `loopback_port_bounds: NpmLoopbackPortBounds`, `backup_and_passthrough: NpmBackupAndPassthroughBounds`, and `call_deadlines: NpmRedirectCallDeadlines`.
//!     Constructed via `NpmRedirectSettings::try_new(params: NpmRedirectSettingsParams) -> NpmRedirectSettingsReturn` and exposing borrow getters for each validated sub-structure.
//! - Pre-fold boundary admission functions:
//!   - `admit_npm_redirect_settings_bytes(raw_bytes: &[u8]) -> NpmRedirectSettingsReturn` (`Result<NpmRedirectSettings, NpmRedirectSettingsError>`): enforces `MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES`, validates UTF-8, parses JSON via `serde_json::from_str`, and delegates to `admit_npm_redirect_settings_value`.
//!   - `admit_npm_redirect_settings_value(value: &serde_json::Value) -> NpmRedirectSettingsReturn`: enforces `MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH`, requires a JSON object root with closed key set (`schema_version`, `allowed_scopes`, `allowed_target_bindings`, `user_npmrc_root_prefix`, `workspace_root_prefix`, `max_npmrc_file_bytes`, `min_loopback_port`, `max_loopback_port`, `default_backup_policy`, `allowed_backup_policies`, `max_passthrough_scopes`, `apply_deadline_millis`, `restore_deadline_millis`, `finalize_deadline_millis`, `observe_deadline_millis`), refuses unknown keys and type mismatches, and requires explicit `schema_version` equal to `NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1`.
//!     Resolves closed-set spellings via [`redirect_port::declaration`] (`RedirectScope::from_name`, `RedirectTargetBindingKind::from_name`, `RedirectBackupPolicy::from_name`), applies shipped defaults for omitted operational fields, and delegates to `NpmRedirectSettings::try_new`.
//! - Distinct pre-fold configuration refusal error:
//!   - `NpmRedirectSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, secret-free) carrying `RedirectDeclaration(RedirectDeclarationError)` unchanged alongside `DocumentTooLarge`, `InvalidUtf8Document`, `InvalidJsonSyntax`, `JsonDepthExceeded`, `RootMustBeJsonObject`, `UnsupportedSchemaVersion`, `UnknownField`, `InvalidFieldType`, `EmptyAllowedSet`, `IncompatibleScopeAndTargetBindings`, `MissingRequiredRootPrefix`, `InvalidRootPrefix`, `NpmrcFileBytesOutOfBounds`, `InvertedLoopbackPortRange`, `DefaultBackupPolicyNotAllowed`, and `CallDeadlineOutOfBounds`.
//! - Test-support and coverage-guided fuzzing surface:
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` and `build_<type>` builders for every owned struct and parameter struct (`NpmrcTargetBounds`, `NpmrcTargetBoundsParams`, `NpmLoopbackPortBounds`, `NpmLoopbackPortBoundsParams`, `NpmBackupAndPassthroughBounds`, `NpmBackupAndPassthroughBoundsParams`, `NpmRedirectCallDeadlines`, `NpmRedirectCallDeadlinesParams`, `NpmRedirectSettings`, `NpmRedirectSettingsParams`; zero enum builders on closed sum types), plus deterministic shrinking `proptest` generators (`arb_valid_npm_redirect_settings_json`, `arb_malformed_npm_redirect_settings_bytes`) seeding `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) with persisted regression fixtures replayed by unit tests.
//!
//! Branches (`NpmrcPathRefusalReason::name`, `NpmRedirectSettingsField::name`, and `NpmRedirectJsonValueKind::name`):
//! - `BRANCH-SETTINGS-CLASSIFIER-ORDER-AND-NAME`: Condition: `ALL` and `name(self)` are evaluated across `NpmrcPathRefusalReason`, `NpmRedirectSettingsField`, and `NpmRedirectJsonValueKind`.
//!   Decision: derived `Ord` orders every closed classifier strictly ascending over `ALL`, and exhaustive `match` maps each variant to its distinct canonical `&'static str` spelling (`schema_version` through `observe_deadline_millis` on `NpmRedirectSettingsField`).
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` is strictly ascending under `Ord` and `name(self)` returns each variant's distinct static spelling.
//!
//! Branches (`admit_npm_redirect_settings_bytes`):
//! - `BRANCH-SETTINGS-BYTES-EXCEEDS-CEILING`: Condition: `raw_bytes.len() > MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES`.
//!   Decision: refuses oversized raw configuration document before UTF-8 validation or JSON parsing.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::DocumentTooLarge { actual_bytes: raw_bytes.len(), max_bytes: MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-SETTINGS-BYTES-INVALID-UTF8`: Condition: `raw_bytes.len() <= MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES` and `std::str::from_utf8(raw_bytes)` fails.
//!   Decision: rejects non-UTF-8 configuration bytes ahead of JSON parsing.
//!   Dependency: `std::str::from_utf8`.
//!   Outcome: returns `Err(NpmRedirectSettingsError::InvalidUtf8Document)`.
//! - `BRANCH-SETTINGS-BYTES-INVALID-JSON`: Condition: `raw_bytes` is valid UTF-8 within ceiling and `serde_json::from_str::<serde_json::Value>` fails.
//!   Decision: refuses malformed JSON syntax as a pre-fold configuration refusal.
//!   Dependency: `serde_json::from_str`.
//!   Outcome: returns `Err(NpmRedirectSettingsError::InvalidJsonSyntax { message })`.
//! - `BRANCH-SETTINGS-BYTES-DELEGATES-VALUE`: Condition: `raw_bytes` decodes to a `serde_json::Value` within ceiling.
//!   Decision: forwards the parsed value to `admit_npm_redirect_settings_value` for depth, schema, and bound validation.
//!   Dependency: `admit_npm_redirect_settings_value`.
//!   Outcome: returns the `Ok(NpmRedirectSettings)` or `Err(NpmRedirectSettingsError)` produced by `admit_npm_redirect_settings_value`.
//!
//! Branches (`admit_npm_redirect_settings_value`):
//! - `BRANCH-SETTINGS-VALUE-DEPTH-EXCEEDED`: Condition: container nesting depth of `value` exceeds `MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH`.
//!   Decision: iterative depth walk refuses overly nested JSON arrays or objects before field narrowing.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::JsonDepthExceeded { max_depth: MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-SETTINGS-VALUE-NON-OBJECT-ROOT`: Condition: `value` is within depth ceiling and is not a `serde_json::Value::Object`.
//!   Decision: refuses non-object top-level JSON documents.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::RootMustBeJsonObject)`.
//! - `BRANCH-SETTINGS-VALUE-UNKNOWN-FIELD`: Condition: root JSON object contains any key outside the declared closed field set.
//!   Decision: rejects unrecognized configuration keys fail-closed so typos or unsupported directives never silently fall back to defaults.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::UnknownField { field_name })`.
//! - `BRANCH-SETTINGS-VALUE-INVALID-FIELD-TYPE`: Condition: `schema_version` is missing or non-unsigned-integer, or any present declared field does not match its expected JSON type (string, string array, or bounded unsigned integer).
//!   Decision: rejects missing required `schema_version` or mistyped field values before domain construction.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::InvalidFieldType { field, expected_kind })`.
//! - `BRANCH-SETTINGS-VALUE-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` is an unsigned integer other than `NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1` (`1`).
//!   Decision: refuses undeclared configuration schema versions as a configuration refusal.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::UnsupportedSchemaVersion { actual_version, supported_version: NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1 })`.
//! - `BRANCH-SETTINGS-VALUE-UNKNOWN-IDENTIFIER-SPELLING`: Condition: any string in `allowed_scopes`, `allowed_target_bindings`, `default_backup_policy`, or `allowed_backup_policies` fails `from_name` in [`redirect_port::declaration`].
//!   Decision: delegates closed-set text admission to `RedirectScope::from_name`, `RedirectTargetBindingKind::from_name`, and `RedirectBackupPolicy::from_name`, propagating `RedirectDeclarationError` unchanged.
//!   Dependency: `RedirectScope::from_name`, `RedirectTargetBindingKind::from_name`, and `RedirectBackupPolicy::from_name` from [`redirect_port::declaration`].
//!   Outcome: returns `Err(NpmRedirectSettingsError::RedirectDeclaration(error))`.
//! - `BRANCH-SETTINGS-VALUE-APPLIES-DEFAULTS-AND-DELEGATES`: Condition: `value` passes depth, root-object, closed-key, type, schema-version, and identifier-spelling checks.
//!   Decision: fills omitted operational fields with shipped defaults (`RedirectScope::ALL`, `RedirectTargetBindingKind::ALL`, `DEFAULT_MAX_NPMRC_FILE_BYTES`, `DEFAULT_MIN_LOOPBACK_PORT`, `DEFAULT_MAX_LOOPBACK_PORT`, `DEFAULT_BACKUP_POLICY`, `RedirectBackupPolicy::ALL`, `DEFAULT_MAX_PASSTHROUGH_SCOPES`, and default call deadlines), constructs `RedirectLoopbackPort` and `RedirectPassthroughCount` via [`redirect_port::declaration`], and delegates to `NpmRedirectSettings::try_new`.
//!   Dependency: `RedirectLoopbackPort::try_new`, `RedirectPassthroughCount::try_new` from [`redirect_port::declaration`], and `NpmRedirectSettings::try_new`.
//!   Outcome: returns `Ok(NpmRedirectSettings)` or propagates `Err(NpmRedirectSettingsError)` from declaration or domain bound validation.
//!
//! Branches (`NpmrcTargetBounds::try_new` and `NpmrcTargetBounds::admits_scope_and_binding`):
//! - `BRANCH-TARGET-BOUNDS-EMPTY-ALLOWED-SET`: Condition: `params.allowed_scopes.is_empty()` or `params.allowed_target_bindings.is_empty()`.
//!   Decision: refuses target bounds admitting zero redirect scopes or zero target binding kinds.
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Err(NpmRedirectSettingsError::EmptyAllowedSet { field })`.
//! - `BRANCH-TARGET-BOUNDS-INCOMPATIBLE-SCOPE-BINDING`: Condition: at least one `scope` in `params.allowed_scopes` admits no `binding_kind` in `params.allowed_target_bindings`.
//!   Decision: checks `scope.admits_target_binding_kind(binding_kind)` from [`redirect_port::declaration`] across `params.allowed_target_bindings` so no admitted scope is unreachable.
//!   Dependency: `RedirectScope::admits_target_binding_kind` from [`redirect_port::declaration`].
//!   Outcome: returns `Err(NpmRedirectSettingsError::IncompatibleScopeAndTargetBindings { scope })`.
//! - `BRANCH-TARGET-BOUNDS-MISSING-REQUIRED-ROOT-PREFIX`: Condition: `RedirectTargetBindingKind::UserConfig` is admitted with `params.user_npmrc_root_prefix.is_none()`, or `RedirectTargetBindingKind::DirectoryRootCommitted` is admitted with `params.workspace_root_prefix.is_none()`.
//!   Decision: requires an explicit holder-scoped root prefix for every admitted target binding kind.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(NpmRedirectSettingsError::MissingRequiredRootPrefix { binding_kind })`.
//! - `BRANCH-TARGET-BOUNDS-INVALID-ROOT-PREFIX`: Condition: any present `user_npmrc_root_prefix` or `workspace_root_prefix` is empty, exceeds `MAX_NPMRC_PATH_BYTES`, contains a NUL byte (`'\0'`), is not an absolute POSIX or Windows path prefix, or contains a `..` parent-directory traversal segment.
//!   Decision: validates path syntax and traversal confinement without touching the host filesystem.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::InvalidRootPrefix { field, reason })`.
//! - `BRANCH-TARGET-BOUNDS-FILE-BYTES-OUT-OF-BOUNDS`: Condition: `params.max_npmrc_file_bytes < MIN_NPMRC_FILE_BYTES` or `params.max_npmrc_file_bytes > MAX_NPMRC_FILE_BYTES`.
//!   Decision: refuses under-sized or oversized `.npmrc` file byte ceilings.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::NpmrcFileBytesOutOfBounds { actual_bytes: params.max_npmrc_file_bytes, min_bytes: MIN_NPMRC_FILE_BYTES, max_bytes: MAX_NPMRC_FILE_BYTES })`.
//! - `BRANCH-TARGET-BOUNDS-VALID-AND-ADMITS`: Condition: all scope, target-binding, root-prefix, and file-size checks succeed, and `admits_scope_and_binding(scope, binding_kind)` is evaluated.
//!   Decision: stores validated bounds privately; `admits_scope_and_binding` returns `true` only when `allowed_scopes.contains(&scope)`, `allowed_target_bindings.contains(&binding_kind)`, and `scope.admits_target_binding_kind(binding_kind)` all hold.
//!   Dependency: `RedirectScope::admits_target_binding_kind` from [`redirect_port::declaration`].
//!   Outcome: returns `Ok(NpmrcTargetBounds)` from `try_new` and exact `bool` admission from `admits_scope_and_binding`.
//!
//! Branches (`NpmLoopbackPortBounds::try_new` and `NpmLoopbackPortBounds::contains`):
//! - `BRANCH-LOOPBACK-BOUNDS-INVERTED-RANGE`: Condition: `params.min_port.get() > params.max_port.get()`.
//!   Decision: refuses inverted unprivileged loopback port bounds.
//!   Dependency: `RedirectLoopbackPort::get` from [`redirect_port::declaration`].
//!   Outcome: returns `Err(NpmRedirectSettingsError::InvertedLoopbackPortRange { min_port: params.min_port.get(), max_port: params.max_port.get() })`.
//! - `BRANCH-LOOPBACK-BOUNDS-VALID-AND-CONTAINS`: Condition: `params.min_port.get() <= params.max_port.get()`, and `contains(port)` is evaluated on any `RedirectLoopbackPort`.
//!   Decision: stores inclusive port range privately; `contains` checks `min_port.get() <= port.get() && port.get() <= max_port.get()`.
//!   Dependency: `RedirectLoopbackPort::get` from [`redirect_port::declaration`].
//!   Outcome: returns `Ok(NpmLoopbackPortBounds)` from `try_new` and exact `bool` range membership from `contains`.
//!
//! Branches (`NpmBackupAndPassthroughBounds::try_new`, `admits_backup_policy`, and `admits_passthrough_count`):
//! - `BRANCH-BACKUP-PASSTHROUGH-EMPTY-POLICIES`: Condition: `params.allowed_backup_policies.is_empty()`.
//!   Decision: refuses backup bounds admitting zero `RedirectBackupPolicy` variants.
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Err(NpmRedirectSettingsError::EmptyAllowedSet { field: NpmRedirectSettingsField::AllowedBackupPolicies })`.
//! - `BRANCH-BACKUP-PASSTHROUGH-DEFAULT-POLICY-DISALLOWED`: Condition: `!params.allowed_backup_policies.contains(&params.default_backup_policy)`.
//!   Decision: refuses a default backup policy absent from the admitted policy set.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(NpmRedirectSettingsError::DefaultBackupPolicyNotAllowed { policy: params.default_backup_policy })`.
//! - `BRANCH-BACKUP-PASSTHROUGH-VALID-AND-ADMITS`: Condition: `allowed_backup_policies` is non-empty and contains `default_backup_policy`, and `admits_backup_policy(policy)` or `admits_passthrough_count(count)` is evaluated.
//!   Decision: stores validated policy set and `max_passthrough_scopes: RedirectPassthroughCount` privately; `admits_backup_policy` checks `allowed_backup_policies.contains(&policy)` and `admits_passthrough_count` checks `count.get() <= max_passthrough_scopes.get()`.
//!   Dependency: `RedirectPassthroughCount::get` from [`redirect_port::declaration`].
//!   Outcome: returns `Ok(NpmBackupAndPassthroughBounds)` from `try_new` and exact `bool` admission from `admits_backup_policy` and `admits_passthrough_count`.
//!
//! Branches (`NpmRedirectCallDeadlines::try_new`):
//! - `BRANCH-CALL-DEADLINES-OUT-OF-BOUNDS`: Condition: any of `apply_deadline_millis`, `restore_deadline_millis`, `finalize_deadline_millis`, or `observe_deadline_millis` is less than `MIN_CALL_DEADLINE_MILLIS` or greater than `MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: refuses zero, sub-floor, or unbounded process-boundary call deadlines naming the offending field.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::CallDeadlineOutOfBounds { field, actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-CALL-DEADLINES-VALID`: Condition: all four call deadlines lie within `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: stores bounded millisecond deadlines privately and projects each infallibly via `std::time::Duration::from_millis`.
//!   Dependency: `std::time::Duration::from_millis`.
//!   Outcome: returns `Ok(NpmRedirectCallDeadlines)`.
//!
//! Branches (`NpmRedirectSettings::try_new`):
//! - `BRANCH-SETTINGS-TRY-NEW-UNSUPPORTED-SCHEMA-VERSION`: Condition: `params.schema_version != NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1`.
//!   Decision: refuses undeclared configuration schema versions even when constructed structurally.
//!   Dependency: none.
//!   Outcome: returns `Err(NpmRedirectSettingsError::UnsupportedSchemaVersion { actual_version: u64::from(params.schema_version), supported_version: NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1 })`.
//! - `BRANCH-SETTINGS-TRY-NEW-DELEGATES-AND-VALID`: Condition: `params.schema_version == NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1`.
//!   Decision: delegates sub-structure validation to `NpmrcTargetBounds::try_new`, `NpmLoopbackPortBounds::try_new`, `NpmBackupAndPassthroughBounds::try_new`, and `NpmRedirectCallDeadlines::try_new`.
//!   Dependency: `NpmrcTargetBounds::try_new`, `NpmLoopbackPortBounds::try_new`, `NpmBackupAndPassthroughBounds::try_new`, and `NpmRedirectCallDeadlines::try_new`.
//!   Outcome: returns `Ok(NpmRedirectSettings)` when all sub-structures succeed, or propagates the first `Err(NpmRedirectSettingsError)` unchanged.

mod admission;
mod bounds;
mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_admission;

pub use admission::{admit_npm_redirect_settings_bytes, admit_npm_redirect_settings_value};
pub use interface::{
    DEFAULT_APPLY_DEADLINE_MILLIS, DEFAULT_BACKUP_POLICY, DEFAULT_FINALIZE_DEADLINE_MILLIS,
    DEFAULT_MAX_LOOPBACK_PORT, DEFAULT_MAX_NPMRC_FILE_BYTES, DEFAULT_MAX_PASSTHROUGH_SCOPES,
    DEFAULT_MIN_LOOPBACK_PORT, DEFAULT_OBSERVE_DEADLINE_MILLIS, DEFAULT_RESTORE_DEADLINE_MILLIS,
    MAX_CALL_DEADLINE_MILLIS, MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES,
    MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH, MAX_NPMRC_FILE_BYTES, MAX_NPMRC_PATH_BYTES,
    MIN_CALL_DEADLINE_MILLIS, MIN_NPMRC_FILE_BYTES, MIN_NPMRC_PATH_BYTES,
    NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1, NpmBackupAndPassthroughBounds,
    NpmBackupAndPassthroughBoundsParams, NpmBackupAndPassthroughBoundsReturn,
    NpmLoopbackPortBounds, NpmLoopbackPortBoundsParams, NpmLoopbackPortBoundsReturn,
    NpmRedirectCallDeadlines, NpmRedirectCallDeadlinesParams, NpmRedirectCallDeadlinesReturn,
    NpmRedirectJsonValueKind, NpmRedirectSettings, NpmRedirectSettingsError,
    NpmRedirectSettingsField, NpmRedirectSettingsParams, NpmRedirectSettingsReturn,
    NpmrcPathRefusalReason, NpmrcTargetBounds, NpmrcTargetBoundsParams, NpmrcTargetBoundsReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    NpmBackupAndPassthroughBoundsOverrides, NpmBackupAndPassthroughBoundsParamsOverrides,
    NpmLoopbackPortBoundsOverrides, NpmLoopbackPortBoundsParamsOverrides,
    NpmRedirectCallDeadlinesOverrides, NpmRedirectCallDeadlinesParamsOverrides,
    NpmRedirectSettingsOverrides, NpmRedirectSettingsParamsOverrides, NpmrcTargetBoundsOverrides,
    NpmrcTargetBoundsParamsOverrides, arb_malformed_npm_redirect_settings_bytes,
    arb_valid_npm_redirect_settings_json, build_npm_backup_and_passthrough_bounds,
    build_npm_backup_and_passthrough_bounds_params, build_npm_loopback_port_bounds,
    build_npm_loopback_port_bounds_params, build_npm_redirect_call_deadlines,
    build_npm_redirect_call_deadlines_params, build_npm_redirect_settings,
    build_npm_redirect_settings_params, build_npmrc_target_bounds,
    build_npmrc_target_bounds_params, npm_redirect_settings_regression_fixtures,
};
