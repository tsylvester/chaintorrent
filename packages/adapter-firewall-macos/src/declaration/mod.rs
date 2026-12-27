//! Static `FirewallMemberDeclaration` for `FirewallIdentifier::Macos` (compensable and resumable finality modes, mandatory single-use presence relation) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::swarm_locators`], and [`firewall_port::declaration`].
//!
//! This adapter declaration folder builds the static pre-fold `FirewallMemberDeclaration` for `FirewallIdentifier::Macos` from a validated `MacosFirewallSettings` value object admitted by [`crate::settings`], declaring all admitted macOS host-firewall rule forms, single-use presence slot forms, cross-slot presence invariants, port-range ceilings, compensable and resumable finality modes, crash-repetition behaviors, and pre-effect refusal posture for composition-root fold admission and sibling `adapter-firewall-macos` folders.
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Non-configurable macOS member-declaration constants (never user-configurable settings; rationale: `SI-19` and `ST-06` fix the macOS platform identity, mandatory single-use presence authorization, compensable and resumable finality modes, crash-repetition coverage, and pre-effect refusal posture across every macOS host firewall deployment):
//!   - `MACOS_FIREWALL_DECLARATION_IDENTIFIER`: `FirewallIdentifier` = `MACOS_FIREWALL_PLATFORM` (`FirewallIdentifier::Macos` from [`crate::settings`] and [`firewall_port::declaration`]).
//!   - `MACOS_FIREWALL_REFUSAL_POSTURE`: `FirewallRefusalPosture` = `FirewallRefusalPosture::PreEffectRefusalOnly` (rationale: admits both `Compensable` and `Resumable` finality modes while failing closed ahead of any host firewall mutation; `FirewallMemberDeclaration::try_new` in [`firewall_port::declaration`] restricts `RefusalMayFollowProvisionalEffect` strictly to `{Compensable}`).
//!   - `MACOS_FIREWALL_SUPPORTED_FINALITY_MODES`: `[FirewallFinalityMode; 2]` = `[FirewallFinalityMode::Compensable, FirewallFinalityMode::Resumable]`, matching `FirewallFinalityMode::ALL` in ascending `Ord` order.
//!   - `MACOS_FIREWALL_SUPPORTED_CRASH_REPETITIONS`: `[FirewallCrashRepetitionBehavior; 2]` = `[FirewallCrashRepetitionBehavior::LeaseFencedIdempotent, FirewallCrashRepetitionBehavior::ReadOnlySafeReplay]`, matching `FirewallCrashRepetitionBehavior::ALL` so both irreversible mutating forms and read-only `QueryRuleState` forms satisfy crash-repetition invariants.
//!   - `MACOS_FIREWALL_ACCEPTED_PRESENCE_FORMS`: `[FirewallPresenceSlotFormDescriptor; 3]` = `[FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery, FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32, FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64]`, matching `FirewallPresenceSlotFormDescriptor::ALL` and mapping active presence nonces onto `SingleUseFormDescriptor::PublicUnscoped` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce`) from [`boundary_wrappers::single_use_wrapper`].
//!   - `MACOS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS`: `[FirewallCrossSlotRelation; 1]` = `[FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence]`, enforcing single-use presence confirmation on every host firewall mutation and forbidding presence nonces on read-only rule queries (`SI-19`).
//!   - `MACOS_FIREWALL_INNER_FAMILY_SELECTION_COUNT`: `usize` = `0` (matching `FirewallMemberDeclaration::inner_family_selection_count`; lease-fenced saga custody over `idempotency-store-port` is infrastructure custody rather than a declared inner family selection).
//!   - `MIN_MACOS_EXPLICIT_RANGE_PORTS`: `u16` = `2` (minimum `max_explicit_port_span` required to admit `FirewallPortSelectionMode::ExplicitRange`, matching `FirewallPortRange::validate_for_selection_mode` in [`firewall_port::declaration`]).
//! - Four-slot standalone trusted declaration builder (`zero` production `Default` impls on deps, params, or payload so unvalidated settings are never fabricated implicitly):
//!   - `DeclareMacosFirewallMemberDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), fieldless because declaration construction performs pure in-memory assembly over validated settings with zero external port calls.
//!   - `DeclareMacosFirewallMemberParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), fieldless because every declaration parameter is either a fixed macOS constant above or carried by the validated `MacosFirewallSettings` payload.
//!   - `DeclareMacosFirewallMemberPayload { pub settings: MacosFirewallSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying the already-admitted `MacosFirewallSettings` value object from [`crate::settings`].
//!   - `DeclareMacosFirewallMemberReturn = FirewallMemberDeclarationReturn` (`Result<FirewallMemberDeclaration, FirewallDeclarationError>` from [`firewall_port::declaration`]), returning the validated `FirewallMemberDeclaration` directly or propagating `FirewallDeclarationError` unchanged with zero panics and zero redundant wrapper errors.
//!   - `DeclareMacosFirewallMemberFn = fn(&DeclareMacosFirewallMemberDeps, DeclareMacosFirewallMemberParams, DeclareMacosFirewallMemberPayload) -> DeclareMacosFirewallMemberReturn` and `pub fn declare_macos_firewall_member(deps: &DeclareMacosFirewallMemberDeps, params: DeclareMacosFirewallMemberParams, payload: DeclareMacosFirewallMemberPayload) -> DeclareMacosFirewallMemberReturn`.
//!   - Rule-form expansion over `FirewallRuleBaseForm`:
//!     - Base-form Cartesian product: fixes `platform: MACOS_FIREWALL_DECLARATION_IDENTIFIER`, spans `FirewallTransportProtocol::ALL` (`Tcp`, `Udp`, `TcpAndUdp`), admitted `FirewallPortSelectionMode` values (`Random` and `ExplicitPort` always, plus `ExplicitRange` when `settings.max_explicit_port_span() >= MIN_MACOS_EXPLICIT_RANGE_PORTS`), `FirewallInterfaceScope::ALL` (`All`, `Loopback`, `LocalNetwork`, `GlobalUnicast`, `SpecificEndpoint`), `FirewallPortMappingPolicy::ALL` (`On`, `Off`), every `FirewallPrivilegeScope` in `FirewallPrivilegeScope::ALL` admitted by `settings.backend_mode().admits_privilege_scope`, and `PrincipalIdFormDescriptor::ALL` (`EvmBytes20`, `ProtocolBytes64`) from [`protocol_products::deployment_identity`].
//!     - Per-base operation and consent expansion: inserts `ApplyConsentedRule` and `FinalizeProvisionalRule` strictly across `FirewallActiveConsentPolicy::ALL` (`Prompt`, `PreConsented`) and `QueryRuleState` and `CompensateRule` across `FirewallConsentPolicy::ALL` (`Prompt`, `PreConsented`, `Disabled`).
//!   - Cross-reference scope note: `FirewallMemberDeclaration` binds `SingleUseWrapper` presence-nonce forms from [`boundary_wrappers::single_use_wrapper`], `SecretWrapper` / `InputFingerprint` execution-scope compatibility from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::idempotency_primitives`], `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], and `FirewallInterfaceScope` endpoint-reachability compatibility from [`protocol_products::swarm_locators`] via [`firewall_port::declaration`].
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `mock.rs` exports standard `<Type>Overrides` and `build_<type>` builders for `DeclareMacosFirewallMemberDeps`, `DeclareMacosFirewallMemberParams`, `DeclareMacosFirewallMemberPayload`, and real validated `build_macos_firewall_member_declaration` delegating to `build_macos_firewall_settings` from [`crate::settings`].
//!
//! Branches (`declare_macos_firewall_member`):
//! - `BRANCH-DECLARE-APP-FIREWALL-ONLY`: Condition: `payload.settings.backend_mode() == MacosFirewallBackendMode::ApplicationFirewallOnly`.
//!   Decision: filters `FirewallPrivilegeScope::ALL` via `MacosFirewallBackendMode::admits_privilege_scope` to admit `FirewallPrivilegeScope::UnprivilegedApplicationPrompt` alone (excluding `ElevatedSystemRule` under least-privilege macOS Application Firewall posture; `SI-19`), builds the deterministic `BTreeSet<FirewallRuleFormDescriptor>` across all admitted protocols, port-selection modes, interface scopes, port-mapping policies, and principal forms, and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `MacosFirewallSettings::backend_mode`, `MacosFirewallBackendMode::admits_privilege_scope`, `MacosFirewallSettings::admitted_port_envelope`, `MacosFirewallSettings::max_explicit_port_span` from [`crate::settings`], and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` for `FirewallIdentifier::Macos` whose `accepted_rule_forms` contain `UnprivilegedApplicationPrompt` forms alone, `inner_family_selection_count() == 0`, and `output_inheritance_rules() == &FIREWALL_OUTPUT_INHERITANCE_RULES`.
//! - `BRANCH-DECLARE-PF-ANCHOR-WITH-APP-FALLBACK`: Condition: `payload.settings.backend_mode() == MacosFirewallBackendMode::PfAnchorWithAppFallback`.
//!   Decision: filters `FirewallPrivilegeScope::ALL` via `MacosFirewallBackendMode::admits_privilege_scope` to admit both `FirewallPrivilegeScope::UnprivilegedApplicationPrompt` and `FirewallPrivilegeScope::ElevatedSystemRule`, builds the deterministic `BTreeSet<FirewallRuleFormDescriptor>` spanning both privilege scopes, and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `MacosFirewallSettings::backend_mode`, `MacosFirewallBackendMode::admits_privilege_scope`, `MacosFirewallSettings::admitted_port_envelope`, `MacosFirewallSettings::max_explicit_port_span` from [`crate::settings`], and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` for `FirewallIdentifier::Macos` whose `accepted_rule_forms` span both `UnprivilegedApplicationPrompt` and `ElevatedSystemRule`.
//! - `BRANCH-DECLARE-PF-ANCHOR-ONLY`: Condition: `payload.settings.backend_mode() == MacosFirewallBackendMode::PfAnchorOnly`.
//!   Decision: filters `FirewallPrivilegeScope::ALL` via `MacosFirewallBackendMode::admits_privilege_scope` to admit `FirewallPrivilegeScope::ElevatedSystemRule` alone (excluding `UnprivilegedApplicationPrompt`), builds the deterministic `BTreeSet<FirewallRuleFormDescriptor>`, and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `MacosFirewallSettings::backend_mode`, `MacosFirewallBackendMode::admits_privilege_scope`, `MacosFirewallSettings::admitted_port_envelope`, `MacosFirewallSettings::max_explicit_port_span` from [`crate::settings`], and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` for `FirewallIdentifier::Macos` whose `accepted_rule_forms` contain `ElevatedSystemRule` forms alone.
//! - `BRANCH-DECLARE-SINGLE-PORT-SPAN-OMITS-EXPLICIT-RANGE`: Condition: `payload.settings.max_explicit_port_span() < MIN_MACOS_EXPLICIT_RANGE_PORTS` (`1_u16`, including a single-port `admitted_port_envelope` where `port_count() == 1`).
//!   Decision: restricts admitted `FirewallPortSelectionMode` values to `FirewallPortSelectionMode::Random` and `FirewallPortSelectionMode::ExplicitPort`, omitting `FirewallPortSelectionMode::ExplicitRange` because `FirewallPortRange::validate_for_selection_mode` requires `2 <= port_count <= max_explicit_span` (`ST-06`), and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `MacosFirewallSettings::max_explicit_port_span`, `MacosFirewallSettings::admitted_port_envelope` from [`crate::settings`], and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` with `max_explicit_range_ports() == 1` and zero `FirewallPortSelectionMode::ExplicitRange` entries in `accepted_rule_forms`.
//! - `BRANCH-DECLARE-MULTI-PORT-SPAN-ADMITS-EXPLICIT-RANGE`: Condition: `payload.settings.max_explicit_port_span() >= MIN_MACOS_EXPLICIT_RANGE_PORTS` (`2_u16..=64_u16`).
//!   Decision: admits all three `FirewallPortSelectionMode::ALL` variants (`Random`, `ExplicitPort`, `ExplicitRange`) bounded by `payload.settings.admitted_port_envelope()` and `payload.settings.max_explicit_port_span()` (`ST-06`), and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `MacosFirewallSettings::max_explicit_port_span`, `MacosFirewallSettings::admitted_port_envelope` from [`crate::settings`], and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` admitting `Random`, `ExplicitPort`, and `ExplicitRange` rule forms within the declared unprivileged port envelope and explicit-range ceiling.
//! - `BRANCH-DECLARE-CONSENT-AND-PRESENCE-INVARIANTS`: Condition: any validated `MacosFirewallSettings` is supplied to `declare_macos_firewall_member`.
//!   Decision: populates `ApplyConsentedRule` and `FinalizeProvisionalRule` strictly over `FirewallActiveConsentPolicy::ALL` (`Prompt`, `PreConsented`, excluding `Disabled` by construction; `SI-19`), populates `QueryRuleState` and `CompensateRule` over `FirewallConsentPolicy::ALL`, supplies `MACOS_FIREWALL_ACCEPTED_PRESENCE_FORMS`, `MACOS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS`, `MACOS_FIREWALL_SUPPORTED_FINALITY_MODES`, `MACOS_FIREWALL_SUPPORTED_CRASH_REPETITIONS`, and `MACOS_FIREWALL_REFUSAL_POSTURE`, and delegates to `FirewallMemberDeclaration::try_new`. Dependency: `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` satisfying every `firewall-port/declaration` cross-slot, platform-parity (`FirewallIdentifier::Macos`), finality, crash-repetition, and refusal-posture invariant, or propagates `Err(FirewallDeclarationError)` unchanged if `FirewallMemberDeclaration::try_new` refuses any parameter.

mod interface;
pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use firewall_port::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallInterfaceScope,
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParams,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallPrivilegeScope,
    FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallTransportProtocol,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

/// Builds the static pre-fold [`FirewallMemberDeclaration`] for `FirewallIdentifier::Macos` from a validated [`crate::settings::MacosFirewallSettings`] value object (`SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-DECLARE-APP-FIREWALL-ONLY, BRANCH-DECLARE-MULTI-PORT-SPAN-ADMITS-EXPLICIT-RANGE, BRANCH-DECLARE-CONSENT-AND-PRESENCE-INVARIANTS
/// // Contract: declare_macos_firewall_member builds a validated FirewallMemberDeclaration for FirewallIdentifier::Macos admitting UnprivilegedApplicationPrompt forms, all port selection modes for span >= 2, and mandatory single-use presence invariants.
/// // Arrange: default validated MacosFirewallSettings admitted from minimal schema_version 1 JSON.
/// // Act: call declare_macos_firewall_member with fieldless deps, fieldless params, and the validated settings payload.
/// // Assert: returns Ok(declaration) for FirewallIdentifier::Macos with PreEffectRefusalOnly posture, inner_family_selection_count 0, and FIREWALL_OUTPUT_INHERITANCE_RULES.
/// use adapter_firewall_macos::declaration::{
///     DeclareMacosFirewallMemberDeps, DeclareMacosFirewallMemberParams,
///     DeclareMacosFirewallMemberPayload, MACOS_FIREWALL_DECLARATION_IDENTIFIER,
///     MACOS_FIREWALL_INNER_FAMILY_SELECTION_COUNT, MACOS_FIREWALL_REFUSAL_POSTURE,
///     declare_macos_firewall_member,
/// };
/// use adapter_firewall_macos::settings::{
///     AdmitMacosFirewallSettingsDeps, AdmitMacosFirewallSettingsParams,
///     admit_macos_firewall_settings,
/// };
/// use firewall_port::declaration::FIREWALL_OUTPUT_INHERITANCE_RULES;
/// use serde_json::json;
///
/// // Arrange
/// let settings = admit_macos_firewall_settings(
///     &AdmitMacosFirewallSettingsDeps {},
///     AdmitMacosFirewallSettingsParams {},
///     json!({ "schema_version": 1 }),
/// )?;
/// let deps = DeclareMacosFirewallMemberDeps {};
/// let params = DeclareMacosFirewallMemberParams {};
/// let payload = DeclareMacosFirewallMemberPayload { settings };
///
/// // Act
/// let declaration = declare_macos_firewall_member(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), MACOS_FIREWALL_DECLARATION_IDENTIFIER);
/// assert_eq!(declaration.refusal_posture(), MACOS_FIREWALL_REFUSAL_POSTURE);
/// assert_eq!(
///     declaration.inner_family_selection_count(),
///     MACOS_FIREWALL_INNER_FAMILY_SELECTION_COUNT
/// );
/// assert_eq!(
///     declaration.output_inheritance_rules(),
///     &FIREWALL_OUTPUT_INHERITANCE_RULES
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_macos_firewall_member(
    _deps: &DeclareMacosFirewallMemberDeps,
    _params: DeclareMacosFirewallMemberParams,
    payload: DeclareMacosFirewallMemberPayload,
) -> DeclareMacosFirewallMemberReturn {
    let settings = payload.settings;
    let admitted_port_selection_modes: &[FirewallPortSelectionMode] =
        if settings.max_explicit_port_span() >= MIN_MACOS_EXPLICIT_RANGE_PORTS {
            &FirewallPortSelectionMode::ALL
        } else {
            &[
                FirewallPortSelectionMode::Random,
                FirewallPortSelectionMode::ExplicitPort,
            ]
        };

    let mut accepted_rule_forms = BTreeSet::new();
    for protocol in FirewallTransportProtocol::ALL {
        for &port_selection_mode in admitted_port_selection_modes {
            for interface_scope in FirewallInterfaceScope::ALL {
                for port_mapping in FirewallPortMappingPolicy::ALL {
                    for privilege_scope in FirewallPrivilegeScope::ALL {
                        if !settings
                            .backend_mode()
                            .admits_privilege_scope(privilege_scope)
                        {
                            continue;
                        }
                        for principal_form in PrincipalIdFormDescriptor::ALL {
                            let base = FirewallRuleBaseForm {
                                platform: MACOS_FIREWALL_DECLARATION_IDENTIFIER,
                                protocol,
                                port_selection_mode,
                                interface_scope,
                                port_mapping,
                                privilege_scope,
                                principal_form,
                            };
                            for consent_policy in FirewallActiveConsentPolicy::ALL {
                                accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::ApplyConsentedRule {
                                        base,
                                        consent_policy,
                                    },
                                );
                                accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                                        base,
                                        consent_policy,
                                    },
                                );
                            }
                            for consent_policy in FirewallConsentPolicy::ALL {
                                accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::QueryRuleState {
                                        base,
                                        consent_policy,
                                    },
                                );
                                accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::CompensateRule {
                                        base,
                                        consent_policy,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    FirewallMemberDeclaration::try_new(FirewallMemberDeclarationConstructorParams {
        identifier: MACOS_FIREWALL_DECLARATION_IDENTIFIER,
        accepted_rule_forms,
        accepted_presence_forms: MACOS_FIREWALL_ACCEPTED_PRESENCE_FORMS.into_iter().collect(),
        required_cross_slot_relations: MACOS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS
            .into_iter()
            .collect(),
        admitted_port_envelope: settings.admitted_port_envelope(),
        max_explicit_range_ports: settings.max_explicit_port_span(),
        supported_finality_modes: MACOS_FIREWALL_SUPPORTED_FINALITY_MODES
            .into_iter()
            .collect(),
        supported_crash_repetitions: MACOS_FIREWALL_SUPPORTED_CRASH_REPETITIONS
            .into_iter()
            .collect(),
        refusal_posture: MACOS_FIREWALL_REFUSAL_POSTURE,
    })
}
