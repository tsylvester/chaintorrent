//! Static `FirewallMemberDeclaration` for `FirewallIdentifier::Windows` (compensable and resumable finality modes, mandatory single-use presence relation) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::swarm_locators`], and [`firewall_port::declaration`].
//!
//! This declaration folder builds the pre-fold static `FirewallMemberDeclaration` for the Windows Defender Firewall adapter from validated `WindowsFirewallSettings` ([`crate::settings`]) with zero process-boundary I/O, zero runtime payload inspection, and zero inner family selections.
//! It binds every declared rule form strictly to `FirewallIdentifier::Windows` (`WINDOWS_FIREWALL_TARGET_PLATFORM`), the admitted `WindowsFirewallSettings::privilege_scope()`, and both Stage-1 `Base` (`EvmBytes20`) and Stage-2 `Chain_PQ` (`ProtocolBytes64`) `PrincipalIdFormDescriptor` variants from [`protocol_products::deployment_identity`], while honoring `SI-19` operator consent gating and `ST-06` listening-port, interface-scope ([`protocol_products::swarm_locators`]), and port-mapping controls.
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Static member-declaration constants bound to `FirewallIdentifier::Windows` ([`firewall_port::declaration`]):
//!   - `WINDOWS_FIREWALL_IDENTIFIER` (`FirewallIdentifier`, equal to `WINDOWS_FIREWALL_TARGET_PLATFORM` `FirewallIdentifier::Windows` from [`crate::settings`], fixed at compile time so the Windows Defender Firewall adapter never declares rule forms for another host OS).
//!   - `WINDOWS_FIREWALL_ACCEPTED_PRESENCE_FORMS` (`[FirewallPresenceSlotFormDescriptor; 3]`, equal to `FirewallPresenceSlotFormDescriptor::ALL`: `[AbsentForReadOnlyQuery, SingleUsePresenceNonce32, SingleUsePresenceNonce64]`, pairing read-only queries with `AbsentForReadOnlyQuery` and irreversible mutations with move-only `32`-byte or `64`-byte single-use `PresenceConfirmationNonce` forms backed by `SingleUseFormDescriptor::PublicUnscoped` from [`boundary_wrappers::single_use_wrapper`]).
//!   - `WINDOWS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS` (`[FirewallCrossSlotRelation; 1]`, `[FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence]`, enforcing mandatory single-use presence confirmation on every mutating rule operation and forbidding extraneous presence material on read-only queries).
//!   - `WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES` (`[FirewallFinalityMode; 2]`, `[FirewallFinalityMode::Compensable, FirewallFinalityMode::Resumable]` in strictly ascending `Ord` order, omitting `terminal` because Windows Defender Firewall rules are always provisionally compensable with wired finalizer and compensating removal or idempotently resumable across restarts).
//!   - `WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS` (`[FirewallCrashRepetitionBehavior; 2]`, `[FirewallCrashRepetitionBehavior::LeaseFencedIdempotent, FirewallCrashRepetitionBehavior::ReadOnlySafeReplay]` in strictly ascending `Ord` order, covering lease-fenced `ExecutionIdempotencyScopeKind` mutations from [`boundary_wrappers::idempotency_primitives`] and safe read-only queries).
//!   - `WINDOWS_FIREWALL_REFUSAL_POSTURE` (`FirewallRefusalPosture::PreEffectRefusalOnly`; rationale: Windows Defender Firewall mutations validate consent, privilege scope, and COM/API preconditions ahead of modifying host firewall rules, and declaring both `Compensable` and `Resumable` finality modes requires `PreEffectRefusalOnly` rather than `RefusalMayFollowProvisionalEffect` under `FirewallMemberDeclaration::try_new`).
//!   - `WINDOWS_FIREWALL_INNER_FAMILY_SELECTION_COUNT` (`usize`, `0`, matching `FirewallMemberDeclaration::inner_family_selection_count`; saga custody uses injected `idempotency-store-port/call` at runtime rather than a nested firewall-family selection, and all diagnostics remain secret-free consistent with [`boundary_wrappers::secret_wrapper`]).
//!   - `WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS` (`u16`, `2_u16`, matching `FirewallPortRange::validate_for_selection_mode` where `FirewallPortSelectionMode::ExplicitRange` requires at least `2` contiguous ports; when `WindowsFirewallSettings::max_explicit_range_ports()` equals `1_u16`, `ExplicitRange` is omitted from `accepted_rule_forms` so no unsatisfiable multi-port rule form is declared).
//! - Four-slot standalone declaration builder surface (trusted form consuming validated `WindowsFirewallSettings`; zero production `Default` on `Deps`, `Params`, and `Payload`):
//!   - `WindowsFirewallDeclarationDeps` (fieldless; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero collaborators called because constructing the static `FirewallMemberDeclaration` from validated settings is a pure pre-fold computation).
//!   - `WindowsFirewallDeclarationParams` (fieldless; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `WindowsFirewallDeclarationPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub settings: WindowsFirewallSettings` from [`crate::settings`].
//!   - `WindowsFirewallDeclarationReturn` (`FirewallMemberDeclarationReturn`, i.e. `Result<FirewallMemberDeclaration, FirewallDeclarationError>` from [`firewall_port::declaration`], propagating `FirewallMemberDeclaration::try_new` directly without panics; every admitted `WindowsFirewallSettings` satisfies all `FirewallMemberDeclaration::try_new` invariants).
//!   - `WindowsFirewallDeclarationFn` (`fn(&WindowsFirewallDeclarationDeps, WindowsFirewallDeclarationParams, WindowsFirewallDeclarationPayload) -> WindowsFirewallDeclarationReturn`).
//!   - `windows_firewall_declaration(deps: &WindowsFirewallDeclarationDeps, params: WindowsFirewallDeclarationParams, payload: WindowsFirewallDeclarationPayload) -> WindowsFirewallDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, standard `<Type>Overrides` and `build_<type>` builders for `WindowsFirewallDeclarationDeps`, `WindowsFirewallDeclarationParams`, and `WindowsFirewallDeclarationPayload`, plus `build_windows_firewall_declaration` (constructing a validated `FirewallMemberDeclaration` from `build_windows_firewall_settings`) and `mock_windows_firewall_declaration` conforming to `WindowsFirewallDeclarationFn`.
//!
//! Branches (`windows_firewall_declaration`):
//! - `BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-OPERATIONS`: Condition: `payload.settings.consent_policy().into_narrowing()` yields `FirewallConsentPolicyNarrowing::Active(active_policy)` (`Prompt` or `PreConsented`) and `payload.settings.max_explicit_range_ports() >= WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS` (`2_u16`).
//!   Decision: builds every `FirewallRuleBaseForm` for `WINDOWS_FIREWALL_IDENTIFIER` across `FirewallTransportProtocol::ALL` (`3`), `FirewallPortSelectionMode::ALL` (`3`: `Random`, `ExplicitPort`, `ExplicitRange`), `FirewallInterfaceScope::ALL` (`5`), `FirewallPortMappingPolicy::ALL` (`2`), `payload.settings.privilege_scope()` (`1`), and `PrincipalIdFormDescriptor::ALL` (`2`, yielding `180` base forms), inserting all four `FirewallRuleFormDescriptor` variants (`ApplyConsentedRule` and `FinalizeProvisionalRule` carrying `active_policy`; `QueryRuleState` and `CompensateRule` carrying `payload.settings.consent_policy()`, yielding `720` accepted rule forms).
//!   Constructs `FirewallMemberDeclaration` via `FirewallMemberDeclaration::try_new` with `WINDOWS_FIREWALL_ACCEPTED_PRESENCE_FORMS`, `WINDOWS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS`, `payload.settings.port_envelope()`, `payload.settings.max_explicit_range_ports()`, `WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES`, `WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS`, and `WINDOWS_FIREWALL_REFUSAL_POSTURE`.
//!   Dependency: `WindowsFirewallSettings` getters from [`crate::settings`], `FirewallConsentPolicy::into_narrowing` and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`], and `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` for `FirewallIdentifier::Windows` with `720` accepted rule forms, `3` accepted presence forms, `1` mandatory cross-slot relation, `0` inner family selections, and `&FIREWALL_OUTPUT_INHERITANCE_RULES`.
//! - `BRANCH-DECLARATION-ACTIVE-CONSENT-SINGLE-PORT-ONLY`: Condition: `payload.settings.consent_policy().into_narrowing()` yields `FirewallConsentPolicyNarrowing::Active(active_policy)` (`Prompt` or `PreConsented`) and `payload.settings.max_explicit_range_ports() < WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS` (`1_u16`).
//!   Decision: omits `FirewallPortSelectionMode::ExplicitRange` (keeping `Random` and `ExplicitPort` alone across all `3` protocols, `5` interface scopes, `2` port-mapping policies, `payload.settings.privilege_scope()`, and `2` `PrincipalIdFormDescriptor` variants, yielding `120` base forms); inserts all four `FirewallRuleFormDescriptor` variants (`480` accepted rule forms); and constructs `FirewallMemberDeclaration` via `FirewallMemberDeclaration::try_new` with the declared presence forms, cross-slot relation, port envelope, `max_explicit_range_ports == 1_u16`, finality modes, crash-repetition behaviors, and `PreEffectRefusalOnly` posture.
//!   Dependency: `WindowsFirewallSettings` getters from [`crate::settings`], `FirewallConsentPolicy::into_narrowing` and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`], and `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` for `FirewallIdentifier::Windows` with `480` accepted rule forms (zero `ExplicitRange` forms), `max_explicit_range_ports == 1_u16`, `3` accepted presence forms, and `1` mandatory cross-slot relation.
//! - `BRANCH-DECLARATION-DISABLED-CONSENT-FULL-PORT-MODES`: Condition: `payload.settings.consent_policy().into_narrowing()` yields `FirewallConsentPolicyNarrowing::Disabled` and `payload.settings.max_explicit_range_ports() >= WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS` (`2_u16`).
//!   Decision: excludes `ApplyConsentedRule` and `FinalizeProvisionalRule` because disabled consent forbids installing or finalizing host firewall rules (`SI-19`), enumerates all `180` `FirewallRuleBaseForm` combinations across `FirewallPortSelectionMode::ALL`, inserts only `QueryRuleState` and `CompensateRule` under `FirewallConsentPolicy::Disabled` (`360` accepted rule forms), and constructs `FirewallMemberDeclaration` via `FirewallMemberDeclaration::try_new`.
//!   Dependency: `WindowsFirewallSettings` getters from [`crate::settings`], `FirewallConsentPolicy::into_narrowing` and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`], and `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` for `FirewallIdentifier::Windows` with `360` accepted rule forms containing solely `QueryRuleState` and `CompensateRule` under `FirewallConsentPolicy::Disabled`, `3` accepted presence forms, and `1` mandatory cross-slot relation.
//! - `BRANCH-DECLARATION-DISABLED-CONSENT-SINGLE-PORT-ONLY`: Condition: `payload.settings.consent_policy().into_narrowing()` yields `FirewallConsentPolicyNarrowing::Disabled` and `payload.settings.max_explicit_range_ports() < WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS` (`1_u16`).
//!   Decision: excludes `ApplyConsentedRule` and `FinalizeProvisionalRule` under disabled consent (`SI-19`) and omits `FirewallPortSelectionMode::ExplicitRange` under `max_explicit_range_ports == 1_u16` (`120` base forms), inserts only `QueryRuleState` and `CompensateRule` under `FirewallConsentPolicy::Disabled` (`240` accepted rule forms), and constructs `FirewallMemberDeclaration` via `FirewallMemberDeclaration::try_new`.
//!   Dependency: `WindowsFirewallSettings` getters from [`crate::settings`], `FirewallConsentPolicy::into_narrowing` and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`], and `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(FirewallMemberDeclaration)` for `FirewallIdentifier::Windows` with `240` accepted rule forms containing solely `QueryRuleState` and `CompensateRule` under `FirewallConsentPolicy::Disabled` (zero `ExplicitRange` forms), `max_explicit_range_ports == 1_u16`, `3` accepted presence forms, and `1` mandatory cross-slot relation.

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
    FirewallConsentPolicyNarrowing, FirewallInterfaceScope, FirewallMemberDeclaration,
    FirewallMemberDeclarationConstructorParams, FirewallPortMappingPolicy,
    FirewallPortSelectionMode, FirewallRuleBaseForm, FirewallRuleFormDescriptor,
    FirewallTransportProtocol,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

const SINGLE_PORT_SELECTION_MODES: [FirewallPortSelectionMode; 2] = [
    FirewallPortSelectionMode::Random,
    FirewallPortSelectionMode::ExplicitPort,
];

/// Builds the static pre-fold [`FirewallMemberDeclaration`] for [`WINDOWS_FIREWALL_IDENTIFIER`] from validated [`crate::settings::WindowsFirewallSettings`].
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-OPERATIONS
/// // Contract: Default admitted WindowsFirewallSettings (Prompt consent, max_explicit_range_ports = 16) builds a FirewallMemberDeclaration for FirewallIdentifier::Windows with 720 accepted rule forms, 3 presence forms, 1 cross-slot relation, 0 inner family selections, and FIREWALL_OUTPUT_INHERITANCE_RULES.
/// // Arrange: Default WindowsFirewallSettings admitted from schema_version 1 JSON and empty deps/params.
/// // Act:     Call windows_firewall_declaration(&deps, params, payload).
/// // Assert:  Declaration identifier is Windows, accepted_rule_forms has 720 entries, accepted_presence_forms has 3 entries, required_cross_slot_relations has 1 entry, inner_family_selection_count is 0, and output_inheritance_rules equals FIREWALL_OUTPUT_INHERITANCE_RULES.
/// use adapter_firewall_windows::declaration::{
///     WINDOWS_FIREWALL_INNER_FAMILY_SELECTION_COUNT, WindowsFirewallDeclarationDeps,
///     WindowsFirewallDeclarationParams, WindowsFirewallDeclarationPayload,
///     windows_firewall_declaration,
/// };
/// use adapter_firewall_windows::settings::{
///     AdmitWindowsFirewallSettingsDeps, AdmitWindowsFirewallSettingsParams,
///     admit_windows_firewall_settings,
/// };
/// use firewall_port::declaration::{FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallIdentifier};
/// use serde_json::json;
///
/// // Arrange
/// let settings = admit_windows_firewall_settings(
///     &AdmitWindowsFirewallSettingsDeps {},
///     AdmitWindowsFirewallSettingsParams {},
///     json!({ "schema_version": 1 }),
/// )?;
/// let deps = WindowsFirewallDeclarationDeps {};
/// let params = WindowsFirewallDeclarationParams {};
/// let payload = WindowsFirewallDeclarationPayload { settings };
///
/// // Act
/// let declaration = windows_firewall_declaration(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), FirewallIdentifier::Windows);
/// assert_eq!(declaration.accepted_rule_forms().len(), 720);
/// assert_eq!(declaration.accepted_presence_forms().len(), 3);
/// assert_eq!(declaration.required_cross_slot_relations().len(), 1);
/// assert_eq!(
///     declaration.inner_family_selection_count(),
///     WINDOWS_FIREWALL_INNER_FAMILY_SELECTION_COUNT
/// );
/// assert_eq!(
///     declaration.output_inheritance_rules(),
///     &FIREWALL_OUTPUT_INHERITANCE_RULES
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn windows_firewall_declaration(
    _deps: &WindowsFirewallDeclarationDeps,
    _params: WindowsFirewallDeclarationParams,
    payload: WindowsFirewallDeclarationPayload,
) -> WindowsFirewallDeclarationReturn {
    let settings = payload.settings;
    let consent_policy = settings.consent_policy();
    let privilege_scope = settings.privilege_scope();
    let max_explicit_range_ports = settings.max_explicit_range_ports();
    let port_selection_modes: &[FirewallPortSelectionMode] =
        if max_explicit_range_ports >= WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS {
            &FirewallPortSelectionMode::ALL
        } else {
            &SINGLE_PORT_SELECTION_MODES
        };
    let narrowing = consent_policy.into_narrowing();

    let mut accepted_rule_forms = BTreeSet::new();
    for &protocol in &FirewallTransportProtocol::ALL {
        for &port_selection_mode in port_selection_modes {
            for &interface_scope in &FirewallInterfaceScope::ALL {
                for &port_mapping in &FirewallPortMappingPolicy::ALL {
                    for &principal_form in &PrincipalIdFormDescriptor::ALL {
                        let base = FirewallRuleBaseForm {
                            platform: WINDOWS_FIREWALL_IDENTIFIER,
                            protocol,
                            port_selection_mode,
                            interface_scope,
                            port_mapping,
                            privilege_scope,
                            principal_form,
                        };
                        match narrowing {
                            FirewallConsentPolicyNarrowing::Active(active_policy) => {
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::ApplyConsentedRule {
                                        base,
                                        consent_policy: active_policy,
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                                        base,
                                        consent_policy: active_policy,
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::QueryRuleState {
                                        base,
                                        consent_policy,
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::CompensateRule {
                                        base,
                                        consent_policy,
                                    },
                                );
                            }
                            FirewallConsentPolicyNarrowing::Disabled => {
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::QueryRuleState {
                                        base,
                                        consent_policy,
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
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
        identifier: WINDOWS_FIREWALL_IDENTIFIER,
        accepted_rule_forms,
        accepted_presence_forms: WINDOWS_FIREWALL_ACCEPTED_PRESENCE_FORMS
            .into_iter()
            .collect(),
        required_cross_slot_relations: WINDOWS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS
            .into_iter()
            .collect(),
        admitted_port_envelope: settings.port_envelope(),
        max_explicit_range_ports,
        supported_finality_modes: WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES
            .into_iter()
            .collect(),
        supported_crash_repetitions: WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS
            .into_iter()
            .collect(),
        refusal_posture: WINDOWS_FIREWALL_REFUSAL_POSTURE,
    })
}
