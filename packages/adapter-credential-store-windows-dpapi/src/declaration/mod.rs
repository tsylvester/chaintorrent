//! Static `CredentialStoreDeclaration` for `CredentialStoreIdentifier::WindowsDpapi` (`ZeroInnerFamilySelections`, `Compensable` and `Resumable` finality modes) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`credential_store_port::declaration`].
//!
//! This adapter-declaration folder constructs the cohesive pre-fold `CredentialStoreDeclaration` for the Windows DPAPI native keystore adapter from validated `WindowsDpapiSettings` in [`crate::settings`] and a caller-supplied holder `BTreeSet<PrincipalId>` allowlist from [`protocol_products::deployment_identity`], enforcing the settings' `max_authorized_principals` least-authority ceiling and `CredentialStoreHolderScope` invariants with zero sibling-folder or process-boundary dependencies.
//! Production code in this folder derives zero `Default`, holds zero `Arc` or `Rc` handles, emits zero `tracing` calls (adapter instrumentation lives exclusively in `crate::adapter`), and forbids `unsafe` (`#![forbid(unsafe_code)]`).
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Non-configurable Windows DPAPI adapter declaration constants (fixed by this adapter package so callers cannot construct mismatched member identifiers, weakened finality modes, unsupported inner selections, or memory-only secret persistence):
//!   - `WINDOWS_DPAPI_IDENTIFIER: CredentialStoreIdentifier = ADAPTER_IDENTIFIER` (`CredentialStoreIdentifier::WindowsDpapi` from [`crate::settings`] and [`credential_store_port::declaration`]).
//!   - `WINDOWS_DPAPI_INNER_SELECTION_POLICY: CredentialStoreInnerSelectionPolicy = CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections` (the adapter declares zero inner family selections; DPAPI protection is private OS FFI and idempotency custody is supplied by the family port's saga-custody boundary).
//!   - `WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH: WrappingKeyWidthClass = WrappingKeyWidthClass::Bits256` (`32`-byte `AES-256-GCM` wrapping key).
//!   - `WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS: [WrappingKeyWidthClass; 1] = [WrappingKeyWidthClass::Bits512]` (`64`-byte `KMAC256` wrapping key).
//!   - `WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS: [WrappingKeyWidthClass; 2] = WrappingKeyWidthClass::ALL` (`[Bits256, Bits512]`).
//!   - `WINDOWS_DPAPI_SUPPORTED_OPERATIONS: [CredentialStoreOperationKind; 6] = CredentialStoreOperationKind::ALL` (cohesive `StoreWrappingKey`, `LoadWrappingKey`, `RotateWrappingKey`, `FinalizeWrappingKey`, `CompensateWrappingKey`, and `RetireWrappingKey`).
//!   - `WINDOWS_DPAPI_SUPPORTED_FINALITY_MODES: [CredentialStoreFinalityMode; 2] = CredentialStoreFinalityMode::ALL` (`Compensable` for provisional `StoreWrappingKey` and `RotateWrappingKey`, and `Resumable` for `FinalizeWrappingKey`, `CompensateWrappingKey`, and `RetireWrappingKey`).
//!   - `WINDOWS_DPAPI_REQUIRED_SLOT_RELATIONS: [CredentialStoreSlotRelation; 3] = CredentialStoreSlotRelation::ALL` (`HolderPrincipalWithinDeclaredScope`, `SingleUseWrappingKeyMatchesExpectedWidth`, and `TransitionTargetSlotDistinctFromPriorOrReplacement`).
//!   - `WINDOWS_DPAPI_CRASH_REPETITION_POLICY: CredentialStoreCrashRepetitionPolicy = CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId`.
//!     Rationale: each DPAPI wrapping-key slot is addressed by its `64`-byte `WrappingKeySlotId` under the holder namespace and lease-fenced idempotency custody, so crash retries deduplicate by slot identity without creating duplicate active key slots.
//!   - `WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY: CredentialStorePostEffectRefusalCapability = CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect`.
//!     Rationale: provisional DPAPI slot writes may be followed by post-write verification or finalizer refusals, which are rolled back via `Compensable` `CompensateWrappingKey` before any prior active slot is retired under `IW-04`.
//!   - `WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion = SettlementOutcomeRecordVersion::V1` from [`boundary_wrappers::idempotency_primitives`].
//!   - `WINDOWS_DPAPI_PERFORMS_IRREVERSIBLE_EFFECT: bool = true` and `WINDOWS_DPAPI_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE: bool = true`.
//!   - `WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS: [SecretFormDescriptor; 2] = [WrappingKeyWidthClass::Bits256.secret_form_descriptor(), WrappingKeyWidthClass::Bits512.secret_form_descriptor()]` from [`boundary_wrappers::secret_wrapper`] (strictly `SecretCustodyClass::CustodyProtected` `SecretMaterialKind::WrappingKey`, excluding all `SecretCustodyClass::MemoryOnly` material under `IW-04` and `CR-07`).
//!   - `WINDOWS_DPAPI_ACCEPTED_SINGLE_USE_FORMS: [SingleUseFormDescriptor; 2] = [WrappingKeyWidthClass::Bits256.single_use_form_descriptor(), WrappingKeyWidthClass::Bits512.single_use_form_descriptor()]` from [`boundary_wrappers::single_use_wrapper`] (strictly `SingleUseFormDescriptor::Unscoped` over `WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS`).
//! - Four-slot standalone declaration builder signature (`interface.rs`, `mod.rs`):
//!   - Fieldless four-slot structs `BuildWindowsDpapiDeclarationDeps` and `BuildWindowsDpapiDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; zero `Default`), each exposing `pub const fn empty() -> Self` (`deps` holds zero collaborator handles because declaration construction invokes no port, and `params` is fieldless because all Windows DPAPI adapter capabilities are fixed non-configurable constants).
//!   - `BuildWindowsDpapiDeclarationPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; zero `Default`) carrying `pub settings: WindowsDpapiSettings` from [`crate::settings`] and `pub authorized_principals: BTreeSet<PrincipalId>` from [`protocol_products::deployment_identity`].
//!   - Return and function-pointer aliases: `BuildWindowsDpapiDeclarationSuccessReturn = CredentialStoreDeclaration` from [`credential_store_port::declaration`], `BuildWindowsDpapiDeclarationErrorReturn = WindowsDpapiDeclarationError`, `BuildWindowsDpapiDeclarationReturn = Result<BuildWindowsDpapiDeclarationSuccessReturn, BuildWindowsDpapiDeclarationErrorReturn>`, and `BuildWindowsDpapiDeclarationFn = fn(&BuildWindowsDpapiDeclarationDeps, BuildWindowsDpapiDeclarationParams, BuildWindowsDpapiDeclarationPayload) -> BuildWindowsDpapiDeclarationReturn`.
//!   - Primary standalone function: `build_windows_dpapi_declaration(deps: &BuildWindowsDpapiDeclarationDeps, params: BuildWindowsDpapiDeclarationParams, payload: BuildWindowsDpapiDeclarationPayload) -> BuildWindowsDpapiDeclarationReturn`.
//! - Distinct pre-fold declaration construction error `WindowsDpapiDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; zero `Default`, zero `Arc` or `Rc`, zero secret bytes, and zero echoed untrusted strings under `CR-07`):
//!   - `AuthorizedPrincipalsExceedSettingsLimit { actual_count: usize, max_allowed_by_settings: usize }` (when `payload.authorized_principals.len() > payload.settings.max_authorized_principals()`).
//!   - `HolderScope(CredentialStoreDeclarationError)` (carrying the underlying `CredentialStoreDeclarationError` from [`credential_store_port::declaration`] unchanged and exposing it via `std::error::Error::source`, triggered when `CredentialStoreHolderScope::try_new` refuses an empty allowlist).
//! - Test-support builders behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - `build_windows_dpapi_declaration_deps() -> BuildWindowsDpapiDeclarationDeps` and `build_windows_dpapi_declaration_params() -> BuildWindowsDpapiDeclarationParams`.
//!   - `#[derive(Default)]` `BuildWindowsDpapiDeclarationPayloadOverrides` (`pub settings: Option<WindowsDpapiSettings>`, `pub authorized_principals: Option<BTreeSet<PrincipalId>>`) and `build_windows_dpapi_declaration_payload(overrides: BuildWindowsDpapiDeclarationPayloadOverrides) -> BuildWindowsDpapiDeclarationPayload` (defaulting to `build_windows_dpapi_settings` from [`crate::settings`] and a single-element `BTreeSet` containing `build_principal_id` from [`protocol_products::deployment_identity`]).
//!
//! Branches (`BuildWindowsDpapiDeclarationDeps::empty` and `BuildWindowsDpapiDeclarationParams::empty`):
//! - `BRANCH-DECLARATION-EMPTY-SLOTS`: Condition: `BuildWindowsDpapiDeclarationDeps::empty()` or `BuildWindowsDpapiDeclarationParams::empty()` is invoked. Decision: constructs the fieldless `deps` or `params` slot value without deriving production `Default`. Dependency: none. Outcome: returns `BuildWindowsDpapiDeclarationDeps {}` or `BuildWindowsDpapiDeclarationParams {}`.
//!
//! Branches (`build_windows_dpapi_declaration`):
//! - `BRANCH-DECLARATION-PRINCIPALS-EXCEED-SETTINGS-LIMIT`: Condition: `payload.authorized_principals.len() > payload.settings.max_authorized_principals()`. Decision: refuses holder principal allowlist exceeding the admitted `WindowsDpapiSettings::max_authorized_principals` least-authority ceiling prior to constructing `CredentialStoreHolderScope` (`IW-04`). Dependency: `WindowsDpapiSettings::max_authorized_principals` from [`crate::settings`]. Outcome: returns `Err(WindowsDpapiDeclarationError::AuthorizedPrincipalsExceedSettingsLimit { actual_count: payload.authorized_principals.len(), max_allowed_by_settings: payload.settings.max_authorized_principals() })`.
//! - `BRANCH-DECLARATION-HOLDER-SCOPE-REFUSED`: Condition: `payload.authorized_principals.len() <= payload.settings.max_authorized_principals()` and `CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams { keystore_namespace: payload.settings.keystore_namespace().to_owned(), authorized_principals: payload.authorized_principals })` returns `Err(error)` (such as `CredentialStoreDeclarationError::EmptyAuthorizedPrincipals` when `payload.authorized_principals.is_empty()`).
//!   Decision: propagates the `CredentialStoreDeclarationError` unchanged inside `WindowsDpapiDeclarationError::HolderScope(error)` without discarding typed error recovery (`IW-04`, `CR-07`). Dependency: `WindowsDpapiSettings::keystore_namespace` from [`crate::settings`] and `CredentialStoreHolderScope::try_new` from [`credential_store_port::declaration`].
//!   Outcome: returns `Err(WindowsDpapiDeclarationError::HolderScope(error))`.
//! - `BRANCH-DECLARATION-BUILD-VALID`: Condition: `payload.authorized_principals.len()` lies within `1..=payload.settings.max_authorized_principals()` and `CredentialStoreHolderScope::try_new(...)` returns `Ok(holder_scope)`.
//!   Decision: constructs the cohesive static `CredentialStoreDeclaration` via `CredentialStoreDeclaration::new_cohesive_adapter` populated with `WINDOWS_DPAPI_IDENTIFIER`, `holder_scope`, `WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH`, `BTreeSet::from(WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS)`, `WINDOWS_DPAPI_CRASH_REPETITION_POLICY`, `WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY`, `WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION`, and an empty additional-versions set (`IW-04`, `CR-07`).
//!   Dependency: `WindowsDpapiSettings::keystore_namespace` from [`crate::settings`], `CredentialStoreHolderScope::try_new`, and `CredentialStoreDeclaration::new_cohesive_adapter` from [`credential_store_port::declaration`].
//!   Outcome: returns `Ok(CredentialStoreDeclaration)` bound to `CredentialStoreIdentifier::WindowsDpapi`, `ZeroInnerFamilySelections`, `Compensable` and `Resumable` finality modes, `Bits256` and `Bits512` wrapping-key widths, and `SettlementOutcomeRecordVersion::V1`.
//!
//! Branches (`WindowsDpapiDeclarationError::fmt` for `std::fmt::Display` and `WindowsDpapiDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `WindowsDpapiDeclarationError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` formats a secret-free diagnostic message strictly from static text, principal counts, or `CredentialStoreDeclarationError::fmt` with zero secret bytes (`CR-07`). Dependency: `CredentialStoreDeclarationError::fmt` and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE`: Condition: `self` is `WindowsDpapiDeclarationError::HolderScope(inner)` queried via `std::error::Error::source`. Decision: exhaustive `match` surfaces the carried `CredentialStoreDeclarationError` reference as the underlying error source. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-NONE`: Condition: `self` is `WindowsDpapiDeclarationError::AuthorizedPrincipalsExceedSettingsLimit { .. }` queried via `std::error::Error::source`. Decision: exhaustive `match` identifies the error as originating directly in `crate::declaration` with no lower error source. Dependency: none. Outcome: returns `None`.

mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use credential_store_port::declaration::{
    CohesiveCredentialStoreDeclarationParams, CredentialStoreDeclaration,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
};

pub use interface::{
    BuildWindowsDpapiDeclarationDeps, BuildWindowsDpapiDeclarationErrorReturn,
    BuildWindowsDpapiDeclarationFn, BuildWindowsDpapiDeclarationParams,
    BuildWindowsDpapiDeclarationPayload, BuildWindowsDpapiDeclarationReturn,
    BuildWindowsDpapiDeclarationSuccessReturn, WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS,
    WINDOWS_DPAPI_ACCEPTED_SINGLE_USE_FORMS, WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
    WINDOWS_DPAPI_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE,
    WINDOWS_DPAPI_CRASH_REPETITION_POLICY, WINDOWS_DPAPI_IDENTIFIER,
    WINDOWS_DPAPI_INNER_SELECTION_POLICY, WINDOWS_DPAPI_PERFORMS_IRREVERSIBLE_EFFECT,
    WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY, WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
    WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH, WINDOWS_DPAPI_REQUIRED_SLOT_RELATIONS,
    WINDOWS_DPAPI_SUPPORTED_FINALITY_MODES, WINDOWS_DPAPI_SUPPORTED_OPERATIONS,
    WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS, WindowsDpapiDeclarationError,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    BuildWindowsDpapiDeclarationPayloadOverrides, build_windows_dpapi_declaration_deps,
    build_windows_dpapi_declaration_params, build_windows_dpapi_declaration_payload,
};

impl BuildWindowsDpapiDeclarationDeps {
    /// Constructs the fieldless collaborator slot without deriving production `Default`.
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl BuildWindowsDpapiDeclarationParams {
    /// Constructs the fieldless parameter slot without deriving production `Default`.
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl fmt::Display for WindowsDpapiDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthorizedPrincipalsExceedSettingsLimit {
                actual_count,
                max_allowed_by_settings,
            } => write!(
                f,
                "Windows DPAPI authorized principal count {actual_count} exceeds settings limit {max_allowed_by_settings}"
            ),
            Self::HolderScope(inner) => {
                write!(f, "Windows DPAPI holder scope rejected: {inner}")
            }
        }
    }
}

impl Error for WindowsDpapiDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::HolderScope(inner) => Some(inner),
            Self::AuthorizedPrincipalsExceedSettingsLimit { .. } => None,
        }
    }
}

/// Constructs the cohesive static [`CredentialStoreDeclaration`] for the Windows DPAPI adapter from validated [`crate::settings::WindowsDpapiSettings`] and a holder principal allowlist.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-DECLARATION-EMPTY-SLOTS, BRANCH-DECLARATION-BUILD-VALID
/// // Contract: build_windows_dpapi_declaration constructs a cohesive WindowsDpapi declaration over validated settings and a single authorized holder principal.
/// // Arrange: fail-closed WindowsDpapiSettings and a one-element PrincipalId allowlist.
/// // Act: call build_windows_dpapi_declaration with empty deps and params.
/// // Assert: returns Ok with WindowsDpapi identifier, ZeroInnerFamilySelections, both wrapping-key widths, and V1 outcome record version.
/// use std::collections::BTreeSet;
/// use adapter_credential_store_windows_dpapi::declaration::{
///     BuildWindowsDpapiDeclarationDeps, BuildWindowsDpapiDeclarationParams,
///     BuildWindowsDpapiDeclarationPayload, WINDOWS_DPAPI_IDENTIFIER,
///     WINDOWS_DPAPI_INNER_SELECTION_POLICY, WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
///     WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS, build_windows_dpapi_declaration,
/// };
/// use adapter_credential_store_windows_dpapi::settings::WindowsDpapiSettings;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let deps = BuildWindowsDpapiDeclarationDeps::empty();
/// let params = BuildWindowsDpapiDeclarationParams::empty();
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let payload = BuildWindowsDpapiDeclarationPayload {
///     settings: WindowsDpapiSettings::fail_closed_defaults(),
///     authorized_principals: BTreeSet::from([principal]),
/// };
///
/// // Act
/// let declaration = build_windows_dpapi_declaration(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), WINDOWS_DPAPI_IDENTIFIER);
/// assert_eq!(declaration.inner_selection_policy(), WINDOWS_DPAPI_INNER_SELECTION_POLICY);
/// assert_eq!(
///     declaration.accepted_wrapping_key_widths(),
///     &BTreeSet::from(WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS)
/// );
/// assert_eq!(
///     declaration.supported_outcome_record_versions(),
///     &BTreeSet::from([WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION])
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn build_windows_dpapi_declaration(
    _deps: &BuildWindowsDpapiDeclarationDeps,
    _params: BuildWindowsDpapiDeclarationParams,
    payload: BuildWindowsDpapiDeclarationPayload,
) -> BuildWindowsDpapiDeclarationReturn {
    let actual_count = payload.authorized_principals.len();
    let max_allowed_by_settings = payload.settings.max_authorized_principals();
    if actual_count > max_allowed_by_settings {
        return Err(
            WindowsDpapiDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
                actual_count,
                max_allowed_by_settings,
            },
        );
    }

    let holder_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: payload.settings.keystore_namespace().to_owned(),
            authorized_principals: payload.authorized_principals,
        })
        .map_err(WindowsDpapiDeclarationError::HolderScope)?;

    Ok(CredentialStoreDeclaration::new_cohesive_adapter(
        CohesiveCredentialStoreDeclarationParams {
            identifier: WINDOWS_DPAPI_IDENTIFIER,
            holder_scope,
            primary_wrapping_key_width: WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH,
            additional_wrapping_key_widths: BTreeSet::from(
                WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
            ),
            crash_repetition_policy: WINDOWS_DPAPI_CRASH_REPETITION_POLICY,
            post_effect_refusal_capability: WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY,
            primary_outcome_record_version: WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
            additional_outcome_record_versions: BTreeSet::new(),
        },
    ))
}
