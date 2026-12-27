//! Static `CredentialStoreDeclaration` assembly for `CredentialStoreIdentifier::LinuxSecretService` (`ZeroInnerFamilySelections`, `Compensable` and `Resumable` finality modes) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`credential_store_port::declaration`].
//!
//! This adapter-declaration folder sits directly above [`crate::settings`] with zero process-boundary or sibling-adapter dependencies. It fixes target operating system (`Linux`) and member identity (`CredentialStoreIdentifier::LinuxSecretService`) as non-configurable adapter constants with zero cross-OS selector fields or unreachable cross-OS refusal branches, binds holder-scoped authorized principals against the settings ceiling, restricts accepted wrapping-key forms to `CustodyProtected` `SecretFormDescriptor::WrappingKey` (`SingleUseFormDescriptor::Unscoped`) widths admitted by [`crate::settings`], and returns a distinct secret-free declaration error separate from family and runtime errors.
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Non-configurable Linux Secret Service adapter declaration constants:
//!   - `MEMBER_IDENTIFIER: CredentialStoreIdentifier = crate::settings::MEMBER_IDENTIFIER` (`CredentialStoreIdentifier::LinuxSecretService` from [`credential_store_port::declaration`], fixed to this adapter package so target OS and member identity are non-configurable).
//!   - `INNER_SELECTION_POLICY: CredentialStoreInnerSelectionPolicy = CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections` (declares zero inner family selections from [`credential_store_port::declaration`]; `idempotency-store-port` saga custody is wired by the adapter boundary outside inner-selection declarations).
//!   - `PERFORMS_IRREVERSIBLE_EFFECT: bool = true` (keystore store, rotate, finalize, compensate, and retire operations mutate OS Secret Service or kernel keyring state).
//!   - `CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE: bool = true` (D-Bus Secret Service and kernel keyring process-boundary calls can fail or refuse after plan admission).
//!   - `SUPPORTED_OPERATIONS: [CredentialStoreOperationKind; 6] = CredentialStoreOperationKind::ALL` (all cohesive operations `StoreWrappingKey`, `LoadWrappingKey`, `RotateWrappingKey`, `FinalizeWrappingKey`, `CompensateWrappingKey`, and `RetireWrappingKey` from [`credential_store_port::declaration`]).
//!   - `SUPPORTED_FINALITY_MODES: [CredentialStoreFinalityMode; 2] = CredentialStoreFinalityMode::ALL` (`Compensable` for provisional store and rotate writes and `Resumable` for finalize, compensate, and retire transitions).
//!   - `REQUIRED_SLOT_RELATIONS: [CredentialStoreSlotRelation; 3] = CredentialStoreSlotRelation::ALL` (`HolderPrincipalWithinDeclaredScope`, `SingleUseWrappingKeyMatchesExpectedWidth`, and `TransitionTargetSlotDistinctFromPriorOrReplacement`, enforcing distinct rotation and retirement slots so active wrapping keys are never overwritten in place before held-envelope verification, `IW-04`).
//!   - `CRASH_REPETITION_POLICY: CredentialStoreCrashRepetitionPolicy = CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId` (irreversible keystore transitions are fenced by `WrappingKeySlotId` and monotonic `FencingToken`, deduplicating crash retries without plan-level crash-repetition opt-in).
//!   - `POST_EFFECT_REFUSAL_CAPABILITY: CredentialStorePostEffectRefusalCapability = CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect` (D-Bus or keyring sessions may lock or refuse promotion after a provisional write, requiring `Compensable` finality with saga finalizer and compensation wiring).
//!   - `PRIMARY_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion = SettlementOutcomeRecordVersion::V1` and `SUPPORTED_OUTCOME_RECORD_VERSIONS: [SettlementOutcomeRecordVersion; 1] = SettlementOutcomeRecordVersion::ALL` (from [`boundary_wrappers::idempotency_primitives`]).
//! - Wrapping-key boundary form posture (`IW-04`, `CR-07`):
//!   - Every admitted `WrappingKeyWidthClass` in `LinuxSecretServiceSettings::accepted_wrapping_key_widths` projects exclusively to `SecretFormDescriptor::WrappingKey` (`SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`]) and `SingleUseFormDescriptor::Unscoped { secret_form }` (from [`boundary_wrappers::single_use_wrapper`]), keeping `SecretCustodyClass::MemoryOnly` material (`DecryptedCredential`, `PieceGroupKey`) and scoped credential-KEM single-use material excluded from keystore persistence.
//! - Standalone four-slot trusted function signature and `*Fn` alias (zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//!   - `DeclareLinuxSecretServiceDeps {}` (fieldless `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; this pure declaration folder invokes zero injected collaborators).
//!   - `DeclareLinuxSecretServiceParams {}` (fieldless `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; all adapter-level declaration policies are fixed non-configurable constants).
//!   - `DeclareLinuxSecretServicePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub settings: LinuxSecretServiceSettings` (from [`crate::settings`]) and `pub authorized_principals: BTreeSet<PrincipalId>` (from [`protocol_products::deployment_identity`]).
//!   - `pub type DeclareLinuxSecretServiceReturn = Result<CredentialStoreDeclaration, LinuxSecretServiceDeclarationError>;`
//!   - `pub type DeclareLinuxSecretServiceFn = fn(&DeclareLinuxSecretServiceDeps, DeclareLinuxSecretServiceParams, DeclareLinuxSecretServicePayload) -> DeclareLinuxSecretServiceReturn;`
//!   - `pub fn declare_linux_secret_service(deps: &DeclareLinuxSecretServiceDeps, params: DeclareLinuxSecretServiceParams, payload: DeclareLinuxSecretServicePayload) -> DeclareLinuxSecretServiceReturn`
//! - Distinct secret-free pre-run declaration error `LinuxSecretServiceDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `String`, `Arc`, `Rc`, or raw secret bytes, `CR-07`):
//!   - `PortDeclaration(CredentialStoreDeclarationError)` (carries the port-level [`credential_store_port::declaration`] refusal unchanged and surfaces it via `std::error::Error::source`).
//!   - `AuthorizedPrincipalsExceedSettingsLimit { actual_count: usize, settings_max_principals: usize }` (refuses holder allowlists exceeding `LinuxSecretServiceSettings::max_authorized_principals`, enforcing the fail-closed single-principal default unless explicitly widened within `MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS`, `IW-04`).
//! - Test-support builders behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `DeclareLinuxSecretServicePayloadOverrides`, `build_declare_linux_secret_service_payload` (computing documented defaults from [`crate::settings`] and [`protocol_products::deployment_identity`] builders), and `build_linux_secret_service_declaration`.
//!
//! Branches (`declare_linux_secret_service`):
//! - `BRANCH-DECLARE-PORT-SCOPE-REFUSED`: Condition: `CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams { keystore_namespace: payload.settings.keystore_namespace().to_owned(), authorized_principals: payload.authorized_principals })` fails (such as empty `authorized_principals` or count exceeding `MAX_HOLDER_SCOPE_PRINCIPALS`).
//!   Decision: fails closed on invalid holder-scope principal cardinality through [`credential_store_port::declaration`] without constructing a declaration (`IW-04`).
//!   Dependency: `LinuxSecretServiceSettings::keystore_namespace` from [`crate::settings`] and `CredentialStoreHolderScope::try_new` from [`credential_store_port::declaration`].
//!   Outcome: returns `Err(LinuxSecretServiceDeclarationError::PortDeclaration(error))` carrying `CredentialStoreDeclarationError` unchanged.
//! - `BRANCH-DECLARE-PRINCIPALS-EXCEED-SETTINGS-LIMIT`: Condition: `CredentialStoreHolderScope::try_new` succeeds and `holder_scope.authorized_principals().len() > payload.settings.max_authorized_principals()`.
//!   Decision: refuses holder principal allowlists wider than the admitted settings ceiling under least authority (`IW-04`).
//!   Dependency: `CredentialStoreHolderScope::authorized_principals` from [`credential_store_port::declaration`] and `LinuxSecretServiceSettings::max_authorized_principals` from [`crate::settings`].
//!   Outcome: returns `Err(LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit { actual_count: holder_scope.authorized_principals().len(), settings_max_principals: payload.settings.max_authorized_principals() })`.
//! - `BRANCH-DECLARE-SUCCESS`: Condition: `CredentialStoreHolderScope::try_new` succeeds and `holder_scope.authorized_principals().len() <= payload.settings.max_authorized_principals()`.
//!   Decision: constructs `CredentialStoreDeclaration` via `CredentialStoreDeclaration::try_new` with `MEMBER_IDENTIFIER`, `holder_scope`, `payload.settings.accepted_wrapping_key_widths().clone()`, `SUPPORTED_OPERATIONS`, `REQUIRED_SLOT_RELATIONS`, `INNER_SELECTION_POLICY`, `PERFORMS_IRREVERSIBLE_EFFECT`, `SUPPORTED_FINALITY_MODES`, `CRASH_REPETITION_POLICY`, `CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE`, `POST_EFFECT_REFUSAL_CAPABILITY`, and `SUPPORTED_OUTCOME_RECORD_VERSIONS`.
//!   Dependency: `LinuxSecretServiceSettings::accepted_wrapping_key_widths` from [`crate::settings`] and `CredentialStoreDeclaration::try_new` from [`credential_store_port::declaration`].
//!   Outcome: returns `Ok(CredentialStoreDeclaration)` bound to `CredentialStoreIdentifier::LinuxSecretService` (`IW-04`, `CR-07`).
//!
//! Branches (`LinuxSecretServiceDeclarationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `LinuxSecretServiceDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates `PortDeclaration` to `CredentialStoreDeclarationError::fmt` and formats only numeric principal counts on `AuthorizedPrincipalsExceedSettingsLimit` with zero secret bytes or raw principal encodings (`CR-07`).
//!   Dependency: `CredentialStoreDeclarationError::fmt` from [`credential_store_port::declaration`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic description and returns `std::fmt::Result`.
//!
//! Branches (`LinuxSecretServiceDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-SOURCE-PORT`: Condition: `self` is `LinuxSecretServiceDeclarationError::PortDeclaration(inner)`.
//!   Decision: exhaustive `match` exposes the carried `CredentialStoreDeclarationError` reference as the underlying error source.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-NONE`: Condition: `self` is `LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit { .. }`.
//!   Decision: exhaustive `match` identifies the error as originating directly in this declaration folder with zero lower source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

pub use interface::{
    CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE, CRASH_REPETITION_POLICY,
    DeclareLinuxSecretServiceDeps, DeclareLinuxSecretServiceFn, DeclareLinuxSecretServiceParams,
    DeclareLinuxSecretServicePayload, DeclareLinuxSecretServiceReturn, INNER_SELECTION_POLICY,
    LinuxSecretServiceDeclarationError, MEMBER_IDENTIFIER, PERFORMS_IRREVERSIBLE_EFFECT,
    POST_EFFECT_REFUSAL_CAPABILITY, PRIMARY_OUTCOME_RECORD_VERSION, REQUIRED_SLOT_RELATIONS,
    SUPPORTED_FINALITY_MODES, SUPPORTED_OPERATIONS, SUPPORTED_OUTCOME_RECORD_VERSIONS,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    DeclareLinuxSecretServicePayloadOverrides, build_declare_linux_secret_service_payload,
    build_linux_secret_service_declaration,
};

use std::fmt;

use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParams,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
};

/// Assembles the static [`CredentialStoreDeclaration`] for [`MEMBER_IDENTIFIER`] (`CredentialStoreIdentifier::LinuxSecretService`) bound to the admitted settings and holder principal allowlist.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-DECLARE-SUCCESS, BRANCH-DECLARE-PRINCIPALS-EXCEED-SETTINGS-LIMIT
/// // Contract: declare_linux_secret_service builds a LinuxSecretService declaration within max_authorized_principals and refuses allowlists exceeding the settings ceiling.
/// // Arrange: default LinuxSecretServiceSettings (max_authorized_principals = 1) and one or two distinct PrincipalId values.
/// // Act:     call declare_linux_secret_service for the single-principal payload and the two-principal payload.
/// // Assert:  single-principal succeeds with LinuxSecretService identifier; two-principal fails with AuthorizedPrincipalsExceedSettingsLimit.
/// use std::collections::BTreeSet;
///
/// use adapter_credential_store_linux_secret_service::declaration::{
///     DeclareLinuxSecretServiceDeps, DeclareLinuxSecretServiceParams,
///     DeclareLinuxSecretServicePayload, LinuxSecretServiceDeclarationError, MEMBER_IDENTIFIER,
///     declare_linux_secret_service,
/// };
/// use adapter_credential_store_linux_secret_service::settings::{
///     AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams,
///     admit_linux_secret_service_settings_bytes,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let settings = admit_linux_secret_service_settings_bytes(
///     &AdmitLinuxSecretServiceSettingsDeps {},
///     AdmitLinuxSecretServiceSettingsParams {},
///     br#"{"schema_version": 1}"#,
/// )?;
/// let principal_a = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let principal_b = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
///
/// // Act
/// let declaration = declare_linux_secret_service(
///     &DeclareLinuxSecretServiceDeps {},
///     DeclareLinuxSecretServiceParams {},
///     DeclareLinuxSecretServicePayload {
///         settings: settings.clone(),
///         authorized_principals: BTreeSet::from([principal_a.clone()]),
///     },
/// )?;
/// let refused = declare_linux_secret_service(
///     &DeclareLinuxSecretServiceDeps {},
///     DeclareLinuxSecretServiceParams {},
///     DeclareLinuxSecretServicePayload {
///         settings,
///         authorized_principals: BTreeSet::from([principal_a, principal_b]),
///     },
/// );
///
/// // Assert
/// assert_eq!(declaration.identifier(), MEMBER_IDENTIFIER);
/// assert_eq!(
///     refused,
///     Err(
///         LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
///             actual_count: 2,
///             settings_max_principals: 1,
///         },
///     )
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_linux_secret_service(
    deps: &DeclareLinuxSecretServiceDeps,
    params: DeclareLinuxSecretServiceParams,
    payload: DeclareLinuxSecretServicePayload,
) -> DeclareLinuxSecretServiceReturn {
    let _ = (deps, params);
    let holder_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: payload.settings.keystore_namespace().to_owned(),
            authorized_principals: payload.authorized_principals,
        })
        .map_err(LinuxSecretServiceDeclarationError::PortDeclaration)?;

    let actual_count = holder_scope.authorized_principals().len();
    let settings_max_principals = payload.settings.max_authorized_principals();
    if actual_count > settings_max_principals {
        return Err(
            LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
                actual_count,
                settings_max_principals,
            },
        );
    }

    CredentialStoreDeclaration::try_new(CredentialStoreDeclarationConstructorParams {
        identifier: MEMBER_IDENTIFIER,
        holder_scope,
        accepted_wrapping_key_widths: payload.settings.accepted_wrapping_key_widths().clone(),
        supported_operations: SUPPORTED_OPERATIONS.into_iter().collect(),
        required_slot_relations: REQUIRED_SLOT_RELATIONS.into_iter().collect(),
        inner_selection_policy: INNER_SELECTION_POLICY,
        performs_irreversible_effect: PERFORMS_IRREVERSIBLE_EFFECT,
        supported_finality_modes: SUPPORTED_FINALITY_MODES.into_iter().collect(),
        crash_repetition_policy: CRASH_REPETITION_POLICY,
        can_raise_post_admission_refusal_or_failure: CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE,
        post_effect_refusal_capability: POST_EFFECT_REFUSAL_CAPABILITY,
        supported_outcome_record_versions: SUPPORTED_OUTCOME_RECORD_VERSIONS.into_iter().collect(),
    })
    .map_err(LinuxSecretServiceDeclarationError::PortDeclaration)
}

impl fmt::Display for LinuxSecretServiceDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortDeclaration(inner) => fmt::Display::fmt(inner, formatter),
            Self::AuthorizedPrincipalsExceedSettingsLimit {
                actual_count,
                settings_max_principals,
            } => write!(
                formatter,
                "authorized principal count {actual_count} exceeds Linux Secret Service settings limit {settings_max_principals}"
            ),
        }
    }
}

impl std::error::Error for LinuxSecretServiceDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PortDeclaration(inner) => Some(inner),
            Self::AuthorizedPrincipalsExceedSettingsLimit { .. } => None,
        }
    }
}
