//! Static `SubmissionMemberDeclaration` builder for `adapter-submission-relayer` (`SubmissionIdentifier::Relayer`, `SubmissionFundingMode::Sponsored`, zero separate `bundler` family `RO-01`, nonzero paid intents and `IntentActionKind::Lock` refused `RO-02`, explicit `IntentCounter` replay policy `X33`, `0-RTT`-rejecting `XA-11` TLS 1.3 with pinned pure `ML-DSA-87`, and `Compensable`/`Resumable` finality) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`submission_port::declaration`].
//!
//! This folder has zero process-boundary dependencies, zero TLS or HTTP client crate types on its public surface, and zero production edges to sibling concretes or adapters.
//! It projects an already-admitted [`crate::settings`] `RelayerSubmissionSettings` value and a requested `SubmissionFinalityMode` into a validated `SubmissionMemberDeclaration` from [`submission_port::declaration`] ahead of the composition-root DAG fold, binding fixed relayer member identity, sponsored free-path funding, explicit monotonic `IntentNonce` replay protection, `PinnedMlDsa87Channel` TLS 1.3 profile verification, `SettlementOutcomeRecordVersion::V1` emitted outcome records from [`boundary_wrappers::idempotency_primitives`], single-use `SignedIntent` slot compatibility with [`boundary_wrappers::single_use_wrapper`], and secret-free `KMAC256` fingerprinting compatibility with [`boundary_wrappers::secret_wrapper`].
//!
//! Requirements:
//! - `LC-13`
//! - `LC07`
//! - `RO-01`
//! - `RO-02`
//! - `XA-11`
//! - `X33`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero TLS/HTTP crate types on the public surface, and zero shared prefix or suffix across any closed enum's variants):
//! - Fixed relayer member-policy constants aligned with [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::key_commitment`], and [`submission_port::declaration`]:
//!   - `RELAYER_SUBMISSION_IDENTIFIER: SubmissionIdentifier = SubmissionIdentifier::Relayer` (`RO-01`, zero separate `bundler` family).
//!   - `RELAYER_FUNDING_MODE: SubmissionFundingMode = SubmissionFundingMode::Sponsored` (`RO-01`).
//!   - `RELAYER_PAYMENT_CLASS: SubmissionPaymentClassForm = SubmissionPaymentClassForm::ZeroPricedFreePath` (`RO-02`, refusing every `NonzeroPaid*` payment class).
//!   - `RELAYER_REPLAY_KEYING_MODE: ReplayKeyingModeIdentifier = ReplayKeyingModeIdentifier::IntentCounter` (`X33`, explicit monotonic `IntentNonce` replay protection, never signature bytes).
//!   - `RELAYER_TLS_PROFILE_FORM: TlsProfileDescriptorFormDescriptor = TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel` (`XA-11`, `0-RTT`-rejecting TLS 1.3 with pinned pure `ML-DSA-87` server authentication).
//!   - `RELAYER_EMITTED_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion = SettlementOutcomeRecordVersion::V1` (additive-versioned data-only outcome records from [`boundary_wrappers::idempotency_primitives`]).
//!   - `RELAYER_REQUIRES_ZERO_RTT_DISABLED: bool = true` (`XA-11`) and `RELAYER_HAS_FIXED_INNER_FAMILY_SELECTIONS: bool = false` (inner families `clock-port`, `idempotency-store-port`, `signature-port`, `chain-forms-port`, and `chain-port` are wired solely by the composition root).
//!   - `RELAYER_SUPPORTED_FINALITY_MODES: [SubmissionFinalityMode; 2] = [SubmissionFinalityMode::Compensable, SubmissionFinalityMode::Resumable]` (refusing `SubmissionFinalityMode::Terminal` because sponsored relayer submission uses compensable provisional sponsorship reservations and resumable read-only receipt queries).
//!   - `RELAYER_COMPENSABLE_OPERATIONS: [SubmissionOperationKind; 4] = [SubmissionOperationKind::SubmitIntent, SubmissionOperationKind::QueryReceipt, SubmissionOperationKind::CompensateProvisional, SubmissionOperationKind::FinalizeProvisional]` and `RELAYER_RESUMABLE_OPERATIONS: [SubmissionOperationKind; 1] = [SubmissionOperationKind::QueryReceipt]`.
//! - Standalone four-slot pre-fold member declaration function and slot structs (zero production `Default` implementations):
//!   - `RelayerDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because static member declaration is pure pre-fold validation with zero external ports).
//!   - `RelayerDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub finality_mode: SubmissionFinalityMode`) selecting `Compensable` primary sponsored submission or `Resumable` read-only receipt confirmation while refusing `Terminal`.
//!   - `RelayerDeclarationPayload<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub settings: &'a RelayerSubmissionSettings`) borrowing the validated pre-fold settings from [`crate::settings`].
//!   - `RelayerDeclarationReturn = Result<SubmissionMemberDeclaration, RelayerDeclarationError>` and `DeclareRelayerSubmissionMemberFn = fn(&RelayerDeclarationDeps, RelayerDeclarationParams, RelayerDeclarationPayload<'_>) -> RelayerDeclarationReturn`.
//!   - `declare_relayer_submission_member(deps: &RelayerDeclarationDeps, params: RelayerDeclarationParams, payload: RelayerDeclarationPayload<'_>) -> RelayerDeclarationReturn`:
//!     - Projects `accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>` deterministically from `payload.settings.accepted_chain_namespaces()` (`Caip2ChainNamespace::Eip155` to `SignedIntentFormDescriptor::EvmEip712` and `Caip2ChainNamespace::ChainPq` to `SignedIntentFormDescriptor::PqNativeMlDsa87` from [`protocol_products::intent_and_voucher_forms`]), preserving single-use `SignedIntent` slot compatibility via `signed_intent_single_use_form_descriptor` from [`submission_port::declaration`] and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`].
//!     - Copies `accepted_chain_namespaces`, `accepted_sponsorship_envelope_forms`, `accepted_quota_allowance_forms`, `accepted_actions`, `supported_confirmation_tiers`, `max_call_payload_bytes`, and `liability_ceilings().max_per_intent_sponsor_units()` from `payload.settings`, binds `SUBMISSION_RECEIPT_FIELD_INHERITANCE` from [`submission_port::declaration`], constructs `SubmissionMemberDeclaration::try_new`, and verifies `declaration.admits_tls_profile(payload.settings.tls_profile())` before returning `Ok(declaration)`.
//!     - Rationale for calling `SubmissionMemberDeclaration::admits_tls_profile` inside `declare_relayer_submission_member`: proves at declaration construction that the admitted `RelayerSubmissionSettings` `TlsProfileDescriptor` satisfies the family-level `XA-11` TLS 1.3 and pinned pure `ML-DSA-87` check ahead of the composition-root DAG fold.
//! - Secret-free uniquely owned declaration error `RelayerDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc`, zero raw secret bytes, and zero HTTP/TLS crate error types):
//!   - `UnsupportedFinalityMode { finality_mode: SubmissionFinalityMode }` (returned when `params.finality_mode == SubmissionFinalityMode::Terminal`; `std::error::Error::source` returns `None`).
//!   - `SubmissionDeclaration(SubmissionDeclarationError)` (preserving upstream [`submission_port::declaration`] validation errors unchanged; `std::error::Error::source` returns `Some(error)`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `RelayerDeclarationDeps` (`RelayerDeclarationDepsOverrides`, `build_relayer_declaration_deps`), `RelayerDeclarationParams` (`RelayerDeclarationParamsOverrides`, `build_relayer_declaration_params`), `RelayerDeclarationPayload` (`RelayerDeclarationPayloadOverrides`, `build_relayer_declaration_payload` taking handed borrow `settings: &'a RelayerSubmissionSettings` ahead of `overrides`), and `build_relayer_submission_member_declaration` (building a valid `SubmissionMemberDeclaration` from `build_relayer_submission_settings` in [`crate::settings`] and `RelayerDeclarationParamsOverrides`).
//!   - Standalone function mock `mock_declare_relayer_submission_member` (`DeclareRelayerSubmissionMemberFn`).
//!
//! Branches (`declare_relayer_submission_member`):
//! - `BRANCH-RELAYER-DECLARATION-UNSUPPORTED-FINALITY`: Condition: `params.finality_mode == SubmissionFinalityMode::Terminal`.
//!   Decision: refuses `Terminal` finality because the sponsored relayer adapter declares only `Compensable` provisional-sponsorship submission and `Resumable` read-only receipt confirmation (`RO-01`, `LC-13`).
//!   Dependency: none.
//!   Outcome: returns `Err(RelayerDeclarationError::UnsupportedFinalityMode { finality_mode: SubmissionFinalityMode::Terminal })`.
//! - `BRANCH-RELAYER-DECLARATION-COMPENSABLE-VALID`: Condition: `params.finality_mode == SubmissionFinalityMode::Compensable` and `payload.settings` holds admitted `RelayerSubmissionSettings`.
//!   Decision: maps `payload.settings.accepted_chain_namespaces()` onto `{EvmEip712, PqNativeMlDsa87}` and binds fixed relayer identity, `Sponsored` funding, `{ZeroPricedFreePath}`, `{PinnedMlDsa87Channel}`, `IntentCounter`, `requires_zero_rtt_disabled == true`, `has_fixed_inner_family_selections == false`, `{V1}`, and `SUBMISSION_RECEIPT_FIELD_INHERITANCE`.
//!   Sets `performs_irreversible_effect == true`, `RELAYER_COMPENSABLE_OPERATIONS`, `supports_idempotent_finalizer == true`, `supports_idempotent_compensation == true`, `KeyedLeaseReconciliation`, `can_raise_post_admission_refusal == true`, and `refusal_can_follow_own_effect == true`, validates via `SubmissionMemberDeclaration::try_new`, and verifies `declaration.admits_tls_profile(payload.settings.tls_profile())` (propagating any upstream `SubmissionDeclarationError` as `Err(RelayerDeclarationError::SubmissionDeclaration(error))`; `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
//!   Dependency: `SubmissionMemberDeclaration::try_new` and `SubmissionMemberDeclaration::admits_tls_profile` from [`submission_port::declaration`].
//!   Outcome: returns `Ok(SubmissionMemberDeclaration)`.
//! - `BRANCH-RELAYER-DECLARATION-RESUMABLE-VALID`: Condition: `params.finality_mode == SubmissionFinalityMode::Resumable` and `payload.settings` holds admitted `RelayerSubmissionSettings`.
//!   Decision: maps `payload.settings.accepted_chain_namespaces()` onto `{EvmEip712, PqNativeMlDsa87}` and binds fixed relayer identity, `Sponsored` funding, `{ZeroPricedFreePath}`, `{PinnedMlDsa87Channel}`, `IntentCounter`, `requires_zero_rtt_disabled == true`, `has_fixed_inner_family_selections == false`, `{V1}`, and `SUBMISSION_RECEIPT_FIELD_INHERITANCE`.
//!   Sets `performs_irreversible_effect == false`, `RELAYER_RESUMABLE_OPERATIONS`, `supports_idempotent_finalizer == false`, `supports_idempotent_compensation == false`, `DirectIdempotentRetry`, `can_raise_post_admission_refusal == true`, and `refusal_can_follow_own_effect == false`, validates via `SubmissionMemberDeclaration::try_new`, and verifies `declaration.admits_tls_profile(payload.settings.tls_profile())` (propagating any upstream `SubmissionDeclarationError` as `Err(RelayerDeclarationError::SubmissionDeclaration(error))`; `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
//!   Dependency: `SubmissionMemberDeclaration::try_new` and `SubmissionMemberDeclaration::admits_tls_profile` from [`submission_port::declaration`].
//!   Outcome: returns `Ok(SubmissionMemberDeclaration)`.
//!
//! Branches (`RelayerDeclarationError` `Display` and `std::error::Error::source`):
//! - `BRANCH-RELAYER-DECLARATION-ERROR-DISPLAY-AND-SOURCE`: Condition: `std::fmt::Display::fmt` or `std::error::Error::source` is evaluated on `RelayerDeclarationError::UnsupportedFinalityMode` or `RelayerDeclarationError::SubmissionDeclaration`.
//!   Decision: formats a secret-free diagnostic message for each variant and delegates `Error::source` solely to the inner `SubmissionDeclarationError` (`Some(error)` on `SubmissionDeclaration`, `None` on `UnsupportedFinalityMode`).
//!   Dependency: `SubmissionFinalityMode::name` and `SubmissionDeclarationError` from [`submission_port::declaration`].
//!   Outcome: writes the formatted diagnostic message and returns `None` or `Some(&SubmissionDeclarationError)`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use submission_port::declaration::{
    SUBMISSION_RECEIPT_FIELD_INHERITANCE, SubmissionCrashRepetitionPolicy, SubmissionFinalityMode,
    SubmissionMemberDeclaration, SubmissionMemberDeclarationConstructorParams,
    signed_intent_single_use_form_descriptor,
};

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

fn signed_intent_form_for_namespace(namespace: Caip2ChainNamespace) -> SignedIntentFormDescriptor {
    match namespace {
        Caip2ChainNamespace::Eip155 => SignedIntentFormDescriptor::EvmEip712,
        Caip2ChainNamespace::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
    }
}

/// Projects an already-admitted [`crate::settings::RelayerSubmissionSettings`] and requested [`SubmissionFinalityMode`] into a validated [`SubmissionMemberDeclaration`].
///
/// # Examples
///
/// ```
/// // Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-RELAYER-DECLARATION-COMPENSABLE-VALID, BRANCH-RELAYER-DECLARATION-RESUMABLE-VALID, BRANCH-RELAYER-DECLARATION-UNSUPPORTED-FINALITY, BRANCH-RELAYER-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: declare_relayer_submission_member admits Compensable and Resumable declarations over validated RelayerSubmissionSettings and refuses Terminal finality with a secret-free RelayerDeclarationError.
/// // Arrange: admit valid RelayerSubmissionSettings from a minimal JSON document and construct RelayerDeclarationDeps and RelayerDeclarationPayload.
/// // Act: invoke declare_relayer_submission_member for Compensable, Resumable, and Terminal finality modes.
/// // Assert: Compensable and Resumable return validated Sponsored Relayer declarations; Terminal returns UnsupportedFinalityMode with Display text and source() == None.
/// use std::error::Error;
/// use adapter_submission_relayer::declaration::{
///     RelayerDeclarationDeps, RelayerDeclarationError, RelayerDeclarationParams,
///     RelayerDeclarationPayload, declare_relayer_submission_member,
/// };
/// use adapter_submission_relayer::settings::{
///     MAX_RELAYER_SETTINGS_JSON_BYTES, RelayerSettingsAdmissionDeps,
///     RelayerSettingsAdmissionParams, RelayerSettingsAdmissionPayload,
///     admit_relayer_submission_settings,
/// };
/// use submission_port::declaration::{
///     SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
/// };
///
/// // Arrange
/// let doc = serde_json::json!({
///     "schema_version": "v1",
///     "endpoint_url": "https://relayer.chaintorrent.example/v1/submit",
///     "pinned_mldsa87_key_commitment_hex": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
/// });
/// let settings = admit_relayer_submission_settings(
///     &RelayerSettingsAdmissionDeps {},
///     RelayerSettingsAdmissionParams {
///         max_document_bytes: MAX_RELAYER_SETTINGS_JSON_BYTES,
///     },
///     RelayerSettingsAdmissionPayload { document: &doc },
/// )?;
/// let deps = RelayerDeclarationDeps {};
/// let payload = RelayerDeclarationPayload {
///     settings: &settings,
/// };
///
/// // Act
/// let compensable = declare_relayer_submission_member(
///     &deps,
///     RelayerDeclarationParams {
///         finality_mode: SubmissionFinalityMode::Compensable,
///     },
///     payload,
/// )?;
/// let resumable = declare_relayer_submission_member(
///     &deps,
///     RelayerDeclarationParams {
///         finality_mode: SubmissionFinalityMode::Resumable,
///     },
///     payload,
/// )?;
/// let terminal_result = declare_relayer_submission_member(
///     &deps,
///     RelayerDeclarationParams {
///         finality_mode: SubmissionFinalityMode::Terminal,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(compensable.identifier(), SubmissionIdentifier::Relayer);
/// assert_eq!(compensable.funding_mode(), SubmissionFundingMode::Sponsored);
/// assert!(compensable.performs_irreversible_effect());
/// assert!(!resumable.performs_irreversible_effect());
/// assert_eq!(
///     terminal_result,
///     Err(RelayerDeclarationError::UnsupportedFinalityMode {
///         finality_mode: SubmissionFinalityMode::Terminal,
///     })
/// );
/// if let Err(error) = terminal_result {
///     assert!(error.to_string().contains("terminal"));
///     assert!(error.source().is_none());
/// }
/// # Ok::<(), Box<dyn Error>>(())
/// ```
pub fn declare_relayer_submission_member(
    _deps: &RelayerDeclarationDeps,
    params: RelayerDeclarationParams,
    payload: RelayerDeclarationPayload<'_>,
) -> RelayerDeclarationReturn {
    let (
        performs_irreversible_effect,
        supported_operations,
        supports_idempotent_finalizer,
        supports_idempotent_compensation,
        crash_repetition_policy,
        can_raise_post_admission_refusal,
        refusal_can_follow_own_effect,
    ) = match params.finality_mode {
        SubmissionFinalityMode::Terminal => {
            return Err(RelayerDeclarationError::UnsupportedFinalityMode {
                finality_mode: SubmissionFinalityMode::Terminal,
            });
        }
        SubmissionFinalityMode::Compensable => (
            true,
            BTreeSet::from(RELAYER_COMPENSABLE_OPERATIONS),
            true,
            true,
            SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
            true,
            true,
        ),
        SubmissionFinalityMode::Resumable => (
            false,
            BTreeSet::from(RELAYER_RESUMABLE_OPERATIONS),
            false,
            false,
            SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
            true,
            false,
        ),
    };

    let accepted_chain_namespaces = payload.settings.accepted_chain_namespaces().clone();
    let accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor> =
        accepted_chain_namespaces
            .iter()
            .copied()
            .map(|namespace| {
                let form = signed_intent_form_for_namespace(namespace);
                let _single_use_form: SingleUseFormDescriptor =
                    signed_intent_single_use_form_descriptor(form);
                form
            })
            .collect();

    let declaration =
        SubmissionMemberDeclaration::try_new(SubmissionMemberDeclarationConstructorParams {
            identifier: RELAYER_SUBMISSION_IDENTIFIER,
            funding_mode: RELAYER_FUNDING_MODE,
            accepted_chain_namespaces,
            accepted_signed_intent_forms,
            accepted_tls_profile_forms: BTreeSet::from([RELAYER_TLS_PROFILE_FORM]),
            accepted_sponsorship_envelope_forms: payload
                .settings
                .accepted_sponsorship_envelope_forms()
                .clone(),
            accepted_quota_allowance_forms: payload
                .settings
                .accepted_quota_allowance_forms()
                .clone(),
            accepted_payment_classes: BTreeSet::from([RELAYER_PAYMENT_CLASS]),
            accepted_actions: payload.settings.accepted_actions().clone(),
            supported_operations,
            supported_confirmation_tiers: payload.settings.supported_confirmation_tiers().clone(),
            emitted_outcome_record_versions: BTreeSet::from([
                RELAYER_EMITTED_OUTCOME_RECORD_VERSION,
            ]),
            output_field_inheritance: BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE),
            replay_keying_mode: RELAYER_REPLAY_KEYING_MODE,
            requires_zero_rtt_disabled: RELAYER_REQUIRES_ZERO_RTT_DISABLED,
            max_call_payload_bytes: payload.settings.max_call_payload_bytes(),
            max_sponsor_units: payload
                .settings
                .liability_ceilings()
                .max_per_intent_sponsor_units(),
            has_fixed_inner_family_selections: RELAYER_HAS_FIXED_INNER_FAMILY_SELECTIONS,
            performs_irreversible_effect,
            finality_mode: params.finality_mode,
            supports_idempotent_finalizer,
            supports_idempotent_compensation,
            crash_repetition_policy,
            can_raise_post_admission_refusal,
            refusal_can_follow_own_effect,
        })
        .map_err(RelayerDeclarationError::SubmissionDeclaration)?;

    declaration
        .admits_tls_profile(payload.settings.tls_profile())
        .map_err(RelayerDeclarationError::SubmissionDeclaration)?;

    Ok(declaration)
}

impl fmt::Display for RelayerDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFinalityMode { finality_mode } => write!(
                formatter,
                "relayer submission member does not support finality mode `{}`",
                finality_mode.name()
            ),
            Self::SubmissionDeclaration(error) => write!(
                formatter,
                "relayer submission member declaration validation failed: {error}"
            ),
        }
    }
}

impl Error for RelayerDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnsupportedFinalityMode { .. } => None,
            Self::SubmissionDeclaration(error) => Some(error),
        }
    }
}
