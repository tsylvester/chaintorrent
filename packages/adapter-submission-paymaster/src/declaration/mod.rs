//! Static `SubmissionMemberDeclaration` builder for `adapter-submission-paymaster` (`SubmissionIdentifier::Paymaster`, `SubmissionFundingMode::Sponsored`, zero separate `bundler` family `RO-01`, nonzero paid intents and `IntentActionKind::Lock` refused `RO-02`, explicit `IntentCounter` replay policy `X33`, `0-RTT`-rejecting `XA-11` TLS 1.3 over `WebPkiBrowserEndpoint` or `PinnedMlDsa87Channel`, and `Compensable`/`Resumable` finality) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`submission_port::declaration`].
//!
//! This folder has zero process-boundary dependencies, zero TLS or HTTP client crate types on its public surface, and zero production edges to sibling concretes or adapters.
//! It projects an already-admitted [`crate::settings`] `PaymasterSubmissionSettings` value and a requested `SubmissionFinalityMode` into a validated `SubmissionMemberDeclaration` from [`submission_port::declaration`] ahead of the composition-root DAG fold, binding fixed paymaster member identity, sponsored free-path funding, explicit monotonic `IntentNonce` replay protection, `XA-11` TLS 1.3 profile verification, `SettlementOutcomeRecordVersion::V1` emitted outcome records from [`boundary_wrappers::idempotency_primitives`], single-use `SignedIntent` slot compatibility with [`boundary_wrappers::single_use_wrapper`], and secret-free `KMAC256` fingerprinting compatibility with [`boundary_wrappers::secret_wrapper`].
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
//! - Fixed paymaster member-policy constants aligned with [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`submission_port::declaration`]:
//!   - `PAYMASTER_SUBMISSION_IDENTIFIER: SubmissionIdentifier = SubmissionIdentifier::Paymaster` (`RO-01`, zero separate `bundler` family).
//!   - `PAYMASTER_FUNDING_MODE: SubmissionFundingMode = SubmissionFundingMode::Sponsored` (`RO-01`).
//!   - `PAYMASTER_PAYMENT_CLASS: SubmissionPaymentClassForm = SubmissionPaymentClassForm::ZeroPricedFreePath` (`RO-02`, refusing every `NonzeroPaid*` payment class).
//!   - `PAYMASTER_REPLAY_KEYING_MODE: ReplayKeyingModeIdentifier = ReplayKeyingModeIdentifier::IntentCounter` (`X33`, explicit monotonic `IntentNonce` replay protection, never signature bytes).
//!   - `PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS: [TlsProfileDescriptorFormDescriptor; 2] = [TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel, TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint]` (`XA-11`, `0-RTT`-rejecting TLS 1.3 over either pinned pure `ML-DSA-87` or WebPKI hybrid endpoint authentication, ordered in ascending `Ord` / `wire_code` order).
//!   - `PAYMASTER_SUPPORTED_CONFIRMATION_TIERS: [SettlementTierIdentifier; 4] = SettlementTierIdentifier::ALL` (`Included`, `Soft`, `Hard`, `Settled` from [`protocol_products::deployment_identity`], because sponsored zero-priced free-path submission supports receipt confirmation across every settlement finality tier without priced-tier restrictions).
//!   - `PAYMASTER_EMITTED_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion = SettlementOutcomeRecordVersion::V1` (additive-versioned data-only outcome records from [`boundary_wrappers::idempotency_primitives`]).
//!   - `PAYMASTER_REQUIRES_ZERO_RTT_DISABLED: bool = true` (`XA-11`) and `PAYMASTER_HAS_FIXED_INNER_FAMILY_SELECTIONS: bool = false` (inner families `clock-port`, `idempotency-store-port`, `signature-port`, `chain-forms-port`, and `chain-port` are wired solely by the composition root).
//!   - `PAYMASTER_SUPPORTED_FINALITY_MODES: [SubmissionFinalityMode; 2] = [SubmissionFinalityMode::Compensable, SubmissionFinalityMode::Resumable]` (refusing `SubmissionFinalityMode::Terminal` because sponsored paymaster submission uses compensable provisional sponsorship reservations and resumable read-only receipt queries).
//!   - `PAYMASTER_COMPENSABLE_OPERATIONS: [SubmissionOperationKind; 4] = [SubmissionOperationKind::SubmitIntent, SubmissionOperationKind::QueryReceipt, SubmissionOperationKind::CompensateProvisional, SubmissionOperationKind::FinalizeProvisional]` and `PAYMASTER_RESUMABLE_OPERATIONS: [SubmissionOperationKind; 1] = [SubmissionOperationKind::QueryReceipt]`.
//! - Standalone four-slot pre-fold member declaration function and slot structs (zero production `Default` implementations):
//!   - `PaymasterDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because static member declaration is pure pre-fold validation with zero external ports).
//!   - `PaymasterDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub finality_mode: SubmissionFinalityMode`) selecting `Compensable` primary sponsored submission or `Resumable` read-only receipt confirmation while refusing `Terminal`.
//!   - `PaymasterDeclarationPayload<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub settings: &'a PaymasterSubmissionSettings`) borrowing the validated pre-fold settings from [`crate::settings`].
//!   - `PaymasterDeclarationReturn = Result<SubmissionMemberDeclaration, PaymasterDeclarationError>` and `DeclarePaymasterSubmissionMemberFn = fn(&PaymasterDeclarationDeps, PaymasterDeclarationParams, PaymasterDeclarationPayload<'_>) -> PaymasterDeclarationReturn`.
//!   - `declare_paymaster_submission_member(deps: &PaymasterDeclarationDeps, params: PaymasterDeclarationParams, payload: PaymasterDeclarationPayload<'_>) -> PaymasterDeclarationReturn`:
//!     - Copies `accepted_chain_namespaces`, `accepted_signed_intent_forms` (verifying single-use `SignedIntent` slot compatibility for every form via `signed_intent_single_use_form_descriptor` from [`submission_port::declaration`] and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]), `accepted_sponsorship_envelope_forms`, `accepted_quota_allowance_forms`, `accepted_actions`, `max_call_payload_bytes`, and `liability_bounds().max_sponsor_units_per_intent()` from `payload.settings` in [`crate::settings`].
//!     - Binds `accepted_tls_profile_forms` to the singleton `BTreeSet::from([payload.settings.tls_profile().form_descriptor()])` (`PinnedMlDsa87Channel` or `WebPkiBrowserEndpoint` from [`protocol_products::key_commitment`]), binds `supported_confirmation_tiers` to `BTreeSet::from(PAYMASTER_SUPPORTED_CONFIRMATION_TIERS)`, binds `SUBMISSION_RECEIPT_FIELD_INHERITANCE` from [`submission_port::declaration`], constructs `SubmissionMemberDeclaration::try_new`, and verifies `declaration.admits_tls_profile(payload.settings.tls_profile())` before returning `Ok(declaration)`.
//!     - Rationale for binding `accepted_tls_profile_forms` to the configured `payload.settings.tls_profile().form_descriptor()` singleton and calling `SubmissionMemberDeclaration::admits_tls_profile`: ensures the pre-fold DAG fold admits a plan's `tls_profile_form` only when this configured paymaster instance actually holds the required authentication material (preventing a WebPKI-configured paymaster from admitting a `PinnedMlDsa87Channel` plan) and proves at declaration construction that the admitted `TlsProfileDescriptor` satisfies the family-level `XA-11` TLS 1.3 check ahead of the fold.
//! - Secret-free uniquely owned declaration error `PaymasterDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc`, zero raw secret bytes, and zero HTTP/TLS crate error types):
//!   - `UnsupportedFinalityMode { finality_mode: SubmissionFinalityMode }` (returned when `params.finality_mode == SubmissionFinalityMode::Terminal`; `std::error::Error::source` returns `None`).
//!   - `SubmissionDeclaration(SubmissionDeclarationError)` (preserving upstream [`submission_port::declaration`] validation errors unchanged; `std::error::Error::source` returns `Some(error)`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `PaymasterDeclarationDeps` (`PaymasterDeclarationDepsOverrides`, `build_paymaster_declaration_deps`), `PaymasterDeclarationParams` (`PaymasterDeclarationParamsOverrides`, `build_paymaster_declaration_params`), `PaymasterDeclarationPayload` (`PaymasterDeclarationPayloadOverrides`, `build_paymaster_declaration_payload` taking handed borrow `settings: &'a PaymasterSubmissionSettings` ahead of `overrides`), and `build_paymaster_submission_member_declaration` (building a valid `SubmissionMemberDeclaration` from `build_paymaster_submission_settings` in [`crate::settings`] and `PaymasterDeclarationParamsOverrides`).
//!   - Standalone function mock `mock_declare_paymaster_submission_member` (`DeclarePaymasterSubmissionMemberFn`).
//!
//! Branches (`declare_paymaster_submission_member`):
//! - `BRANCH-PAYMASTER-DECLARATION-UNSUPPORTED-FINALITY`: Condition: `params.finality_mode == SubmissionFinalityMode::Terminal`.
//!   Decision: refuses `Terminal` finality because the sponsored paymaster adapter declares only `Compensable` provisional-sponsorship submission and `Resumable` read-only receipt confirmation (`RO-01`, `LC-13`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterDeclarationError::UnsupportedFinalityMode { finality_mode: SubmissionFinalityMode::Terminal })`.
//! - `BRANCH-PAYMASTER-DECLARATION-COMPENSABLE-VALID`: Condition: `params.finality_mode == SubmissionFinalityMode::Compensable` and `payload.settings` holds admitted `PaymasterSubmissionSettings`.
//!   Decision: copies `accepted_chain_namespaces`, `accepted_signed_intent_forms` (checking `signed_intent_single_use_form_descriptor` on every form), `accepted_sponsorship_envelope_forms`, `accepted_quota_allowance_forms`, `accepted_actions`, `max_call_payload_bytes`, and `liability_bounds().max_sponsor_units_per_intent()` from `payload.settings`, and binds fixed paymaster identity, `Sponsored` funding, `{ZeroPricedFreePath}`, `{payload.settings.tls_profile().form_descriptor()}`, `PAYMASTER_SUPPORTED_CONFIRMATION_TIERS`, `IntentCounter`, `requires_zero_rtt_disabled == true`, `has_fixed_inner_family_selections == false`, `{V1}`, and `SUBMISSION_RECEIPT_FIELD_INHERITANCE`.
//!   Sets `performs_irreversible_effect == true`, `PAYMASTER_COMPENSABLE_OPERATIONS`, `supports_idempotent_finalizer == true`, `supports_idempotent_compensation == true`, `KeyedLeaseReconciliation`, `can_raise_post_admission_refusal == true`, and `refusal_can_follow_own_effect == true`, validates via `SubmissionMemberDeclaration::try_new`, and verifies `declaration.admits_tls_profile(payload.settings.tls_profile())` (propagating any upstream `SubmissionDeclarationError` as `Err(PaymasterDeclarationError::SubmissionDeclaration(error))`; `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
//!   Dependency: `signed_intent_single_use_form_descriptor`, `SubmissionMemberDeclaration::try_new`, and `SubmissionMemberDeclaration::admits_tls_profile` from [`submission_port::declaration`].
//!   Outcome: returns `Ok(SubmissionMemberDeclaration)`.
//! - `BRANCH-PAYMASTER-DECLARATION-RESUMABLE-VALID`: Condition: `params.finality_mode == SubmissionFinalityMode::Resumable` and `payload.settings` holds admitted `PaymasterSubmissionSettings`.
//!   Decision: copies `accepted_chain_namespaces`, `accepted_signed_intent_forms` (checking `signed_intent_single_use_form_descriptor` on every form), `accepted_sponsorship_envelope_forms`, `accepted_quota_allowance_forms`, `accepted_actions`, `max_call_payload_bytes`, and `liability_bounds().max_sponsor_units_per_intent()` from `payload.settings`, and binds fixed paymaster identity, `Sponsored` funding, `{ZeroPricedFreePath}`, `{payload.settings.tls_profile().form_descriptor()}`, `PAYMASTER_SUPPORTED_CONFIRMATION_TIERS`, `IntentCounter`, `requires_zero_rtt_disabled == true`, `has_fixed_inner_family_selections == false`, `{V1}`, and `SUBMISSION_RECEIPT_FIELD_INHERITANCE`.
//!   Sets `performs_irreversible_effect == false`, `PAYMASTER_RESUMABLE_OPERATIONS`, `supports_idempotent_finalizer == false`, `supports_idempotent_compensation == false`, `DirectIdempotentRetry`, `can_raise_post_admission_refusal == true`, and `refusal_can_follow_own_effect == false`, validates via `SubmissionMemberDeclaration::try_new`, and verifies `declaration.admits_tls_profile(payload.settings.tls_profile())` (propagating any upstream `SubmissionDeclarationError` as `Err(PaymasterDeclarationError::SubmissionDeclaration(error))`; `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
//!   Dependency: `signed_intent_single_use_form_descriptor`, `SubmissionMemberDeclaration::try_new`, and `SubmissionMemberDeclaration::admits_tls_profile` from [`submission_port::declaration`].
//!   Outcome: returns `Ok(SubmissionMemberDeclaration)`.
//!
//! Branches (`PaymasterDeclarationError` `Display` and `std::error::Error::source`):
//! - `BRANCH-PAYMASTER-DECLARATION-ERROR-DISPLAY-AND-SOURCE`: Condition: `std::fmt::Display::fmt` or `std::error::Error::source` is evaluated on `PaymasterDeclarationError::UnsupportedFinalityMode` or `PaymasterDeclarationError::SubmissionDeclaration`.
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
use submission_port::declaration::{
    SUBMISSION_RECEIPT_FIELD_INHERITANCE, SubmissionCrashRepetitionPolicy, SubmissionFinalityMode,
    SubmissionMemberDeclaration, SubmissionMemberDeclarationConstructorParams,
    signed_intent_single_use_form_descriptor,
};

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

/// Projects an already-admitted [`crate::settings::PaymasterSubmissionSettings`] and requested [`SubmissionFinalityMode`] into a validated [`SubmissionMemberDeclaration`].
///
/// # Examples
///
/// ```
/// // Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-PAYMASTER-DECLARATION-COMPENSABLE-VALID, BRANCH-PAYMASTER-DECLARATION-RESUMABLE-VALID, BRANCH-PAYMASTER-DECLARATION-UNSUPPORTED-FINALITY, BRANCH-PAYMASTER-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: declare_paymaster_submission_member admits Compensable and Resumable declarations over validated PaymasterSubmissionSettings and refuses Terminal finality with a secret-free PaymasterDeclarationError.
/// // Arrange: admit valid PaymasterSubmissionSettings from minimal JSON bytes and construct PaymasterDeclarationDeps and PaymasterDeclarationPayload.
/// // Act: invoke declare_paymaster_submission_member for Compensable, Resumable, and Terminal finality modes.
/// // Assert: Compensable and Resumable return validated Sponsored Paymaster declarations; Terminal returns UnsupportedFinalityMode with Display text and source() == None.
/// use std::error::Error;
/// use adapter_submission_paymaster::declaration::{
///     PaymasterDeclarationDeps, PaymasterDeclarationError, PaymasterDeclarationParams,
///     PaymasterDeclarationPayload, declare_paymaster_submission_member,
/// };
/// use adapter_submission_paymaster::settings::admit_paymaster_settings_from_bytes;
/// use submission_port::declaration::{
///     SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
/// };
///
/// // Arrange
/// let raw = br#"{"schema_version":"v1","endpoint_url":"https://paymaster.example.invalid/v1/rpc","admitted_chain_ids":["eip155:8453","chainpq:512001"]}"#;
/// let settings = admit_paymaster_settings_from_bytes(raw)?;
/// let deps = PaymasterDeclarationDeps {};
/// let payload = PaymasterDeclarationPayload {
///     settings: &settings,
/// };
///
/// // Act
/// let compensable = declare_paymaster_submission_member(
///     &deps,
///     PaymasterDeclarationParams {
///         finality_mode: SubmissionFinalityMode::Compensable,
///     },
///     payload,
/// )?;
/// let resumable = declare_paymaster_submission_member(
///     &deps,
///     PaymasterDeclarationParams {
///         finality_mode: SubmissionFinalityMode::Resumable,
///     },
///     payload,
/// )?;
/// let terminal_result = declare_paymaster_submission_member(
///     &deps,
///     PaymasterDeclarationParams {
///         finality_mode: SubmissionFinalityMode::Terminal,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(compensable.identifier(), SubmissionIdentifier::Paymaster);
/// assert_eq!(compensable.funding_mode(), SubmissionFundingMode::Sponsored);
/// assert!(compensable.performs_irreversible_effect());
/// assert!(!resumable.performs_irreversible_effect());
/// assert_eq!(
///     terminal_result,
///     Err(PaymasterDeclarationError::UnsupportedFinalityMode {
///         finality_mode: SubmissionFinalityMode::Terminal,
///     })
/// );
/// if let Err(error) = terminal_result {
///     assert!(error.to_string().contains("terminal"));
///     assert!(error.source().is_none());
/// }
/// # Ok::<(), Box<dyn Error>>(())
/// ```
pub fn declare_paymaster_submission_member(
    _deps: &PaymasterDeclarationDeps,
    params: PaymasterDeclarationParams,
    payload: PaymasterDeclarationPayload<'_>,
) -> PaymasterDeclarationReturn {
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
            return Err(PaymasterDeclarationError::UnsupportedFinalityMode {
                finality_mode: SubmissionFinalityMode::Terminal,
            });
        }
        SubmissionFinalityMode::Compensable => (
            true,
            BTreeSet::from(PAYMASTER_COMPENSABLE_OPERATIONS),
            true,
            true,
            SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
            true,
            true,
        ),
        SubmissionFinalityMode::Resumable => (
            false,
            BTreeSet::from(PAYMASTER_RESUMABLE_OPERATIONS),
            false,
            false,
            SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
            true,
            false,
        ),
    };

    let accepted_chain_namespaces = payload.settings.accepted_chain_namespaces().clone();
    let accepted_signed_intent_forms = payload.settings.accepted_signed_intent_forms().clone();
    for &form in &accepted_signed_intent_forms {
        let _single_use_form: SingleUseFormDescriptor =
            signed_intent_single_use_form_descriptor(form);
    }

    let declaration =
        SubmissionMemberDeclaration::try_new(SubmissionMemberDeclarationConstructorParams {
            identifier: PAYMASTER_SUBMISSION_IDENTIFIER,
            funding_mode: PAYMASTER_FUNDING_MODE,
            accepted_chain_namespaces,
            accepted_signed_intent_forms,
            accepted_tls_profile_forms: BTreeSet::from([payload
                .settings
                .tls_profile()
                .form_descriptor()]),
            accepted_sponsorship_envelope_forms: payload
                .settings
                .accepted_sponsorship_envelope_forms()
                .clone(),
            accepted_quota_allowance_forms: payload
                .settings
                .accepted_quota_allowance_forms()
                .clone(),
            accepted_payment_classes: BTreeSet::from([PAYMASTER_PAYMENT_CLASS]),
            accepted_actions: payload.settings.accepted_actions().clone(),
            supported_operations,
            supported_confirmation_tiers: BTreeSet::from(PAYMASTER_SUPPORTED_CONFIRMATION_TIERS),
            emitted_outcome_record_versions: BTreeSet::from([
                PAYMASTER_EMITTED_OUTCOME_RECORD_VERSION,
            ]),
            output_field_inheritance: BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE),
            replay_keying_mode: PAYMASTER_REPLAY_KEYING_MODE,
            requires_zero_rtt_disabled: PAYMASTER_REQUIRES_ZERO_RTT_DISABLED,
            max_call_payload_bytes: payload.settings.max_call_payload_bytes(),
            max_sponsor_units: payload
                .settings
                .liability_bounds()
                .max_sponsor_units_per_intent(),
            has_fixed_inner_family_selections: PAYMASTER_HAS_FIXED_INNER_FAMILY_SELECTIONS,
            performs_irreversible_effect,
            finality_mode: params.finality_mode,
            supports_idempotent_finalizer,
            supports_idempotent_compensation,
            crash_repetition_policy,
            can_raise_post_admission_refusal,
            refusal_can_follow_own_effect,
        })
        .map_err(PaymasterDeclarationError::SubmissionDeclaration)?;

    declaration
        .admits_tls_profile(payload.settings.tls_profile())
        .map_err(PaymasterDeclarationError::SubmissionDeclaration)?;

    Ok(declaration)
}

impl fmt::Display for PaymasterDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFinalityMode { finality_mode } => write!(
                formatter,
                "paymaster submission member does not support finality mode `{}`",
                finality_mode.name()
            ),
            Self::SubmissionDeclaration(error) => write!(
                formatter,
                "paymaster submission member declaration validation failed: {error}"
            ),
        }
    }
}

impl Error for PaymasterDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnsupportedFinalityMode { .. } => None,
            Self::SubmissionDeclaration(error) => Some(error),
        }
    }
}
