//! Static `CredentialStoreDeclaration` for `CredentialStoreIdentifier::MacosKeychain` (`ZeroInnerFamilySelections`, `Compensable` and `Resumable` finality modes, holder-scoped least-authority `CredentialStoreHolderScope`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`credential_store_port::declaration`].
//!
//! This folder sits directly above [`crate::settings`] in `adapter-credential-store-macos-keychain` with zero process-boundary or sibling-adapter dependencies. It owns the fixed non-configurable macOS Keychain member-declaration constants, the strict four-slot standalone declaration builder (`declare_macos_keychain_member`) pairing admitted `MacosKeychainSettings` with a bounded runtime holder `BTreeSet<PrincipalId>` into `CredentialStoreHolderScope` and cohesive `CredentialStoreDeclaration`, the secret-free pre-fold `MacosKeychainDeclarationError` refusal, and `test-support` builders.
//!
//! Rationale for static declaration posture: macOS Keychain wrapping-key capabilities (`Bits256` and `Bits512` `CustodyProtected` wrapping keys, local-only non-synchronizable storage, zero decrypted-material persistence, `ZeroInnerFamilySelections`, slot-ID deduplicated crash repetition via lease-fenced `idempotency-store-port` custody, and provisional post-effect refusal covered by `Compensable` finality) are fixed by platform contract and `IW-04` / `CR-07`, while holder scope binds the admitted `MacosKeychainSettings` namespace and principal-cardinality ceiling to the composition root's runtime `PrincipalId` allowlist before the DAG fold.
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Non-configurable macOS Keychain declaration constants (fixed by platform and `IW-04` / `CR-07`; never exposed as JSON settings, reusing `MACOS_KEYCHAIN_MEMBER_IDENTIFIER`, `MACOS_KEYCHAIN_SYNCHRONIZABLE = false`, and `MACOS_KEYCHAIN_PERSISTS_DECRYPTED_MATERIAL = false` from [`crate::settings`]):
//!   - `MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH: WrappingKeyWidthClass = WrappingKeyWidthClass::Bits256` (`32`-byte `AES-256-GCM` wrapping-key width from [`credential_store_port::declaration`]).
//!   - `MACOS_KEYCHAIN_ACCEPTED_WRAPPING_KEY_WIDTHS: [WrappingKeyWidthClass; 2] = [WrappingKeyWidthClass::Bits256, WrappingKeyWidthClass::Bits512]` (matching `WrappingKeyWidthClass::ALL` across `256`-bit and `512`-bit symmetric wrapping-key hierarchies).
//!   - `MACOS_KEYCHAIN_ACCEPTED_SECRET_FORMS: [SecretFormDescriptor; 2] = [WrappingKeyWidthClass::Bits256.secret_form_descriptor(), WrappingKeyWidthClass::Bits512.secret_form_descriptor()]` (from [`boundary_wrappers::secret_wrapper`]; strictly `SecretCustodyClass::CustodyProtected` wrapping-key forms, refusing `MemoryOnly` decrypted credentials and piece-group keys under `CR-07` and `IW-04`).
//!   - `MACOS_KEYCHAIN_ACCEPTED_SINGLE_USE_FORMS: [SingleUseFormDescriptor; 2] = [WrappingKeyWidthClass::Bits256.single_use_form_descriptor(), WrappingKeyWidthClass::Bits512.single_use_form_descriptor()]` (from [`boundary_wrappers::single_use_wrapper`]; strictly `SingleUseFormDescriptor::Unscoped` wrapping-key forms accepted on `StoreWrappingKey` and `RotateWrappingKey`).
//!   - `MACOS_KEYCHAIN_SUPPORTED_OPERATIONS: [CredentialStoreOperationKind; 6] = CredentialStoreOperationKind::ALL` (`StoreWrappingKey`, `LoadWrappingKey`, `RotateWrappingKey`, `FinalizeWrappingKey`, `CompensateWrappingKey`, `RetireWrappingKey`).
//!   - `MACOS_KEYCHAIN_REQUIRED_SLOT_RELATIONS: [CredentialStoreSlotRelation; 3] = CredentialStoreSlotRelation::ALL` (`HolderPrincipalWithinDeclaredScope`, `SingleUseWrappingKeyMatchesExpectedWidth`, `TransitionTargetSlotDistinctFromPriorOrReplacement`).
//!   - `MACOS_KEYCHAIN_INNER_SELECTION_POLICY: CredentialStoreInnerSelectionPolicy = CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections`.
//!   - `MACOS_KEYCHAIN_PERFORMS_IRREVERSIBLE_EFFECT: bool = true`.
//!   - `MACOS_KEYCHAIN_SUPPORTED_FINALITY_MODES: [CredentialStoreFinalityMode; 2] = CredentialStoreFinalityMode::ALL` (`Compensable`, `Resumable`).
//!   - `MACOS_KEYCHAIN_CRASH_REPETITION_POLICY: CredentialStoreCrashRepetitionPolicy = CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId` (Keychain items are addressed by `(keystore_namespace, slot_id)` under lease-fenced idempotency custody so post-crash retries deduplicate by slot identifier).
//!   - `MACOS_KEYCHAIN_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE: bool = true`.
//!   - `MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY: CredentialStorePostEffectRefusalCapability = CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect` (a provisional Keychain write can fail before promotion and is rolled back by `CompensateWrappingKey` under `Compensable` finality).
//!   - `MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion = SettlementOutcomeRecordVersion::V1` and `MACOS_KEYCHAIN_SUPPORTED_OUTCOME_RECORD_VERSIONS: [SettlementOutcomeRecordVersion; 1] = SettlementOutcomeRecordVersion::ALL` (from [`boundary_wrappers::idempotency_primitives`]).
//! - Strict four-slot standalone declaration surface (`deps`, `params`, `payload`, named `*Fn` alias, two-arm `Result` return; zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//!   - `DeclareMacosKeychainMemberDeps {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; zero collaborators called because static declaration construction performs zero process-boundary I/O).
//!   - `DeclareMacosKeychainMemberParams { pub settings: MacosKeychainSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`; holds the already-admitted `MacosKeychainSettings` from [`crate::settings`]).
//!   - `DeclareMacosKeychainMemberPayload { pub authorized_principals: BTreeSet<PrincipalId> }` (`Clone`, `Debug`, `PartialEq`, `Eq`; holds the runtime holder principal allowlist over `PrincipalId` from [`protocol_products::deployment_identity`]).
//!   - `DeclareMacosKeychainMemberReturn = Result<CredentialStoreDeclaration, MacosKeychainDeclarationError>`.
//!   - `DeclareMacosKeychainMemberFn = fn(&DeclareMacosKeychainMemberDeps, DeclareMacosKeychainMemberParams, DeclareMacosKeychainMemberPayload) -> DeclareMacosKeychainMemberReturn`.
//!   - `pub fn declare_macos_keychain_member(deps: &DeclareMacosKeychainMemberDeps, params: DeclareMacosKeychainMemberParams, payload: DeclareMacosKeychainMemberPayload) -> DeclareMacosKeychainMemberReturn`.
//! - Secret-free uniquely owned pre-fold declaration refusal `MacosKeychainDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; distinct from `MacosKeychainSettingsError`, `CredentialStoreError`, and `MacosKeychainError`, holding zero `Arc` or `Rc` handles and echoing zero raw principal bytes or secret material under `CR-07`):
//!   - `AuthorizedPrincipalsExceedConfiguredMaximum { actual_count: usize, configured_max_count: usize }` — `payload.authorized_principals.len()` exceeds `params.settings.max_authorized_principals()`.
//!   - `PortDeclaration(CredentialStoreDeclarationError)` — wraps `CredentialStoreDeclarationError` from [`credential_store_port::declaration`] unchanged (including `EmptyAuthorizedPrincipals` when `payload.authorized_principals` is empty below `MIN_HOLDER_SCOPE_PRINCIPALS` = `1`) and exposes it by reference through `std::error::Error::source`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `DeclareMacosKeychainMemberParamsOverrides { pub settings: Option<MacosKeychainSettings> }` and `build_declare_macos_keychain_member_params(overrides: DeclareMacosKeychainMemberParamsOverrides) -> DeclareMacosKeychainMemberParams` (defaulting `settings` via `build_macos_keychain_settings` from [`crate::settings`]).
//!   - `#[derive(Default)]` `DeclareMacosKeychainMemberPayloadOverrides { pub authorized_principals: Option<BTreeSet<PrincipalId>> }` and `build_declare_macos_keychain_member_payload(overrides: DeclareMacosKeychainMemberPayloadOverrides) -> DeclareMacosKeychainMemberPayload` (defaulting `authorized_principals` to a single-principal `BTreeSet` built via `build_principal_id` from [`protocol_products::deployment_identity`], matching `DEFAULT_MAX_AUTHORIZED_PRINCIPALS = 1`).
//!   - `#[derive(Default)]` `MacosKeychainDeclarationBuilderOverrides { pub settings: Option<MacosKeychainSettings>, pub authorized_principals: Option<BTreeSet<PrincipalId>> }` and `build_macos_keychain_declaration(overrides: MacosKeychainDeclarationBuilderOverrides) -> CredentialStoreDeclaration`.
//!
//! Branches (`declare_macos_keychain_member`):
//! - `BRANCH-DECLARE-PRINCIPALS-EXCEED-CONFIGURED-MAX`: Condition: `payload.authorized_principals.len() > params.settings.max_authorized_principals()`.
//!   Decision: enforces the admitted `MacosKeychainSettings::max_authorized_principals()` ceiling ahead of holder-scope construction so runtime principal sets cannot widen beyond the configured least-authority cap (`IW-04`). Dependency: `MacosKeychainSettings::max_authorized_principals` from [`crate::settings`].
//!   Outcome: returns `Err(MacosKeychainDeclarationError::AuthorizedPrincipalsExceedConfiguredMaximum { actual_count: payload.authorized_principals.len(), configured_max_count: params.settings.max_authorized_principals() })`.
//! - `BRANCH-DECLARE-HOLDER-SCOPE-REFUSED`: Condition: `payload.authorized_principals.len() <= params.settings.max_authorized_principals()` and `CredentialStoreHolderScope::try_new` returns `Err(error)` (including empty `payload.authorized_principals` below `MIN_HOLDER_SCOPE_PRINCIPALS` = `1`, yielding `CredentialStoreDeclarationError::EmptyAuthorizedPrincipals` under least authority (`IW-04`)).
//!   Decision: propagates port-level holder-scope declaration refusal unchanged without panicking or losing error-source type recovery. Dependency: `MacosKeychainSettings::keystore_namespace` from [`crate::settings`] and `CredentialStoreHolderScope::try_new` from [`credential_store_port::declaration`].
//!   Outcome: returns `Err(MacosKeychainDeclarationError::PortDeclaration(error))`.
//! - `BRANCH-DECLARE-VALID`: Condition: `payload.authorized_principals.len() <= params.settings.max_authorized_principals()` and `CredentialStoreHolderScope::try_new` returns `Ok(holder_scope)`.
//!   Decision: constructs the cohesive static `CredentialStoreDeclaration` for `MACOS_KEYCHAIN_MEMBER_IDENTIFIER` (`CredentialStoreIdentifier::MacosKeychain`) over `holder_scope`, `MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH` (`Bits256`) plus `WrappingKeyWidthClass::Bits512`, `MACOS_KEYCHAIN_CRASH_REPETITION_POLICY` (`DeduplicatedBySlotId`), `MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY` (`RefusalMayFollowProvisionalEffect`), `MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION` (`SettlementOutcomeRecordVersion::V1`), and empty `additional_outcome_record_versions` (`IW-04`, `CR-07`). Dependency: `MacosKeychainSettings::keystore_namespace` from [`crate::settings`], `CredentialStoreHolderScope::try_new`, and `CredentialStoreDeclaration::new_cohesive_adapter` from [`credential_store_port::declaration`].
//!   Outcome: returns `Ok(CredentialStoreDeclaration)` bound to `CredentialStoreIdentifier::MacosKeychain`, `holder_scope`, `MACOS_KEYCHAIN_ACCEPTED_WRAPPING_KEY_WIDTHS`, `MACOS_KEYCHAIN_SUPPORTED_OPERATIONS`, `MACOS_KEYCHAIN_REQUIRED_SLOT_RELATIONS`, `MACOS_KEYCHAIN_INNER_SELECTION_POLICY`, `MACOS_KEYCHAIN_SUPPORTED_FINALITY_MODES`, and `MACOS_KEYCHAIN_SUPPORTED_OUTCOME_RECORD_VERSIONS`.
//!
//! Branches (`MacosKeychainDeclarationError::fmt` for `std::fmt::Display` and `MacosKeychainDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `MacosKeychainDeclarationError` variant (`AuthorizedPrincipalsExceedConfiguredMaximum` or `PortDeclaration`) is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from non-secret cardinality bounds or delegated `CredentialStoreDeclarationError::fmt` alone without echoing raw principal identifiers or secret bytes (`CR-07`). Dependency: `CredentialStoreDeclarationError::fmt` from [`credential_store_port::declaration`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE`: Condition: `MacosKeychainDeclarationError` is queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` returns `Some(inner)` on `PortDeclaration(inner)` preserving `CredentialStoreDeclarationError` downcasting by reference, and `None` on `AuthorizedPrincipalsExceedConfiguredMaximum`. Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` on `PortDeclaration` and `None` on adapter-local variants.

mod interface;
pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::fmt;

use credential_store_port::declaration::{
    CohesiveCredentialStoreDeclarationParams, CredentialStoreDeclaration,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams, WrappingKeyWidthClass,
};

use crate::settings::MACOS_KEYCHAIN_MEMBER_IDENTIFIER;

/// Builds the static holder-scoped [`CredentialStoreDeclaration`] for `CredentialStoreIdentifier::MacosKeychain`.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-DECLARE-VALID, BRANCH-DECLARE-PRINCIPALS-EXCEED-CONFIGURED-MAX
/// // Contract: declare_macos_keychain_member binds admitted MacosKeychainSettings and a bounded PrincipalId set into a cohesive MacosKeychain declaration and refuses principal sets exceeding max_authorized_principals().
/// // Arrange: admitted MacosKeychainSettings (max_authorized_principals = 1) and one-principal / two-principal sets.
/// // Act: invoke declare_macos_keychain_member with one principal and then two principals.
/// // Assert: one principal returns Ok(CredentialStoreDeclaration) for MacosKeychain; two principals returns Err(AuthorizedPrincipalsExceedConfiguredMaximum { actual_count: 2, configured_max_count: 1 }).
/// use std::collections::BTreeSet;
/// use adapter_credential_store_macos_keychain::declaration::{
///     DeclareMacosKeychainMemberDeps, DeclareMacosKeychainMemberParams,
///     DeclareMacosKeychainMemberPayload, MacosKeychainDeclarationError,
///     declare_macos_keychain_member,
/// };
/// use adapter_credential_store_macos_keychain::settings::{
///     AdmitMacosKeychainSettingsBytesDeps, AdmitMacosKeychainSettingsBytesParams,
///     admit_macos_keychain_settings_bytes,
/// };
/// use credential_store_port::declaration::CredentialStoreIdentifier;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let settings = admit_macos_keychain_settings_bytes(
///     &AdmitMacosKeychainSettingsBytesDeps {},
///     AdmitMacosKeychainSettingsBytesParams {},
///     br#"{"schema_version":"v1"}"#,
/// )?;
/// let first_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let second_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
///
/// // Act
/// let declaration = declare_macos_keychain_member(
///     &DeclareMacosKeychainMemberDeps {},
///     DeclareMacosKeychainMemberParams {
///         settings: settings.clone(),
///     },
///     DeclareMacosKeychainMemberPayload {
///         authorized_principals: BTreeSet::from([first_principal.clone()]),
///     },
/// )?;
/// let exceeded = declare_macos_keychain_member(
///     &DeclareMacosKeychainMemberDeps {},
///     DeclareMacosKeychainMemberParams { settings },
///     DeclareMacosKeychainMemberPayload {
///         authorized_principals: BTreeSet::from([first_principal, second_principal]),
///     },
/// );
///
/// // Assert
/// assert_eq!(declaration.identifier(), CredentialStoreIdentifier::MacosKeychain);
/// assert_eq!(declaration.holder_scope().authorized_principals().len(), 1);
/// assert_eq!(
///     exceeded,
///     Err(MacosKeychainDeclarationError::AuthorizedPrincipalsExceedConfiguredMaximum {
///         actual_count: 2,
///         configured_max_count: 1,
///     })
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_macos_keychain_member(
    deps: &DeclareMacosKeychainMemberDeps,
    params: DeclareMacosKeychainMemberParams,
    payload: DeclareMacosKeychainMemberPayload,
) -> DeclareMacosKeychainMemberReturn {
    let _ = deps;
    let configured_max_count = params.settings.max_authorized_principals();
    let actual_count = payload.authorized_principals.len();
    if actual_count > configured_max_count {
        return Err(
            MacosKeychainDeclarationError::AuthorizedPrincipalsExceedConfiguredMaximum {
                actual_count,
                configured_max_count,
            },
        );
    }

    let holder_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: params.settings.keystore_namespace().to_owned(),
            authorized_principals: payload.authorized_principals,
        })
        .map_err(MacosKeychainDeclarationError::PortDeclaration)?;

    Ok(CredentialStoreDeclaration::new_cohesive_adapter(
        CohesiveCredentialStoreDeclarationParams {
            identifier: MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
            holder_scope,
            primary_wrapping_key_width: MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH,
            additional_wrapping_key_widths: BTreeSet::from([WrappingKeyWidthClass::Bits512]),
            crash_repetition_policy: MACOS_KEYCHAIN_CRASH_REPETITION_POLICY,
            post_effect_refusal_capability: MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY,
            primary_outcome_record_version: MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION,
            additional_outcome_record_versions: BTreeSet::new(),
        },
    ))
}

impl fmt::Display for MacosKeychainDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthorizedPrincipalsExceedConfiguredMaximum {
                actual_count,
                configured_max_count,
            } => write!(
                f,
                "authorized principal count {actual_count} exceeds configured macOS Keychain maximum {configured_max_count}"
            ),
            Self::PortDeclaration(inner) => {
                write!(f, "macOS Keychain port declaration refused: {inner}")
            }
        }
    }
}

impl std::error::Error for MacosKeychainDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AuthorizedPrincipalsExceedConfiguredMaximum { .. } => None,
            Self::PortDeclaration(inner) => Some(inner),
        }
    }
}
