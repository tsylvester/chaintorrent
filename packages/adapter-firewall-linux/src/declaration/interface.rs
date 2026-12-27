//! Public constants, validated declaration wrapper, constructor and four-slot entrypoint types, return aliases, and error surface for [`super`].

use firewall_port::declaration::{
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallFinalityMode, FirewallIdentifier, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPortRange, FirewallPresenceSlotFormDescriptor, FirewallRefusalPosture,
};

use crate::settings::LinuxFirewallSettings;

/// Fixed host firewall member identifier for Linux (`"linux"`).
pub const LINUX_FIREWALL_IDENTIFIER: FirewallIdentifier = FirewallIdentifier::Linux;

/// Finality modes supported by the Linux host firewall adapter (`Compensable` and `Resumable`; excludes `terminal` by construction).
pub const LINUX_FIREWALL_SUPPORTED_FINALITY_MODES: [FirewallFinalityMode; 2] = [
    FirewallFinalityMode::Compensable,
    FirewallFinalityMode::Resumable,
];

/// Crash-repetition behaviors supported by the Linux host firewall adapter (`LeaseFencedIdempotent` and `ReadOnlySafeReplay`).
pub const LINUX_FIREWALL_SUPPORTED_CRASH_REPETITIONS: [FirewallCrashRepetitionBehavior; 2] = [
    FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
    FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
];

/// Post-admission refusal posture for the Linux host firewall adapter (`PreEffectRefusalOnly`).
pub const LINUX_FIREWALL_REFUSAL_POSTURE: FirewallRefusalPosture =
    FirewallRefusalPosture::PreEffectRefusalOnly;

/// Mandatory cross-slot relations enforced by the Linux host firewall adapter (`SI-19`).
pub const LINUX_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS: [FirewallCrossSlotRelation; 1] =
    [FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence];

/// Complete set of presence-authorization slot forms accepted by the Linux host firewall adapter (`AbsentForReadOnlyQuery`, `32`-byte, and `64`-byte nonces).
pub const LINUX_FIREWALL_ACCEPTED_PRESENCE_FORMS: [FirewallPresenceSlotFormDescriptor; 3] =
    FirewallPresenceSlotFormDescriptor::ALL;

/// Fixed inner family selection count declared by the Linux host firewall adapter (`0`).
pub const LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT: usize = 0_usize;

/// Constructor input parameters for [`LinuxFirewallDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallDeclarationConstructorParams {
    /// Explicitly supplied validated Linux host firewall settings (zero production defaults).
    pub settings: LinuxFirewallSettings,
}

/// Validated static `FirewallMemberDeclaration` wrapper for `FirewallIdentifier::Linux` (`SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-MODES, BRANCH-DECLARATION-ACCESSORS
/// // Contract: LinuxFirewallDeclaration::try_new constructs a validated Linux declaration with 360 rule forms under default Prompt settings and projects all static posture accessors.
/// // Arrange: default validated LinuxFirewallSettings (Prompt consent, max_explicit_range_ports 16).
/// // Act: construct LinuxFirewallDeclaration::try_new and query identifier, backend, refusal_posture, inner_family_selection_count, output_inheritance_rules, and accepted_rule_forms.
/// // Assert: declaration targets Linux with Nftables, PreEffectRefusalOnly, 0 inner selections, 8 inheritance rules, and 360 accepted rule forms.
/// use adapter_firewall_linux::declaration::{
///     LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT, LINUX_FIREWALL_REFUSAL_POSTURE,
///     LinuxFirewallDeclaration, LinuxFirewallDeclarationConstructorParams,
///     LinuxFirewallDeclarationError,
/// };
/// use adapter_firewall_linux::settings::{LinuxFirewallBackend, LinuxFirewallSettings};
/// use firewall_port::declaration::{FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallIdentifier};
///
/// // Arrange
/// let settings = LinuxFirewallSettings::default_settings();
///
/// // Act
/// let declaration = LinuxFirewallDeclaration::try_new(
///     LinuxFirewallDeclarationConstructorParams { settings },
/// )?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), FirewallIdentifier::Linux);
/// assert_eq!(declaration.backend(), LinuxFirewallBackend::Nftables);
/// assert_eq!(declaration.refusal_posture(), LINUX_FIREWALL_REFUSAL_POSTURE);
/// assert_eq!(
///     declaration.inner_family_selection_count(),
///     LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT
/// );
/// assert_eq!(
///     declaration.output_inheritance_rules(),
///     &FIREWALL_OUTPUT_INHERITANCE_RULES
/// );
/// assert_eq!(declaration.member_declaration().accepted_rule_forms().len(), 360);
/// # Ok::<(), LinuxFirewallDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallDeclaration {
    pub(super) settings: LinuxFirewallSettings,
    pub(super) member_declaration: firewall_port::declaration::FirewallMemberDeclaration,
}

/// Two-arm return type for [`LinuxFirewallDeclaration::try_new`] and [`super::declare_linux_firewall_member`].
pub type LinuxFirewallDeclarationReturn =
    Result<LinuxFirewallDeclaration, LinuxFirewallDeclarationError>;

/// Two-arm return type for [`LinuxFirewallDeclaration::admits_input_forms`].
pub type LinuxFirewallInputFormsAdmissionReturn = Result<(), LinuxFirewallDeclarationError>;

/// Two-arm return type for [`LinuxFirewallDeclaration::admits_rule_spec`].
pub type LinuxFirewallRuleSpecAdmissionReturn = Result<(), LinuxFirewallDeclarationError>;

/// Two-arm return type for [`LinuxFirewallDeclaration::derive_output_form`].
pub type LinuxFirewallDerivedOutputFormReturn =
    Result<FirewallOutputFormDescriptor, LinuxFirewallDeclarationError>;

/// Fieldless dependency slot for [`super::declare_linux_firewall_member`] (static declaration performs zero process-boundary or inner-family calls).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationDeps {}

/// Fieldless parameter slot for [`super::declare_linux_firewall_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationParams {}

/// Payload slot carrying validated [`LinuxFirewallSettings`] into [`super::declare_linux_firewall_member`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationPayload {
    /// Explicitly supplied validated Linux host firewall settings.
    pub settings: LinuxFirewallSettings,
}

/// Standalone four-slot function pointer signature for [`super::declare_linux_firewall_member`].
pub type LinuxFirewallDeclarationFn = fn(
    &LinuxFirewallDeclarationDeps,
    LinuxFirewallDeclarationParams,
    LinuxFirewallDeclarationPayload,
) -> LinuxFirewallDeclarationReturn;

/// Uniquely owned, thread-safe, secret-free error surface for [`super`] (`SI-19`, `ST-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxFirewallDeclarationError {
    /// Upstream [`FirewallDeclarationError`] surfaced unchanged with `Error::source` delegation.
    FirewallDeclaration(FirewallDeclarationError),
    /// Rule form descriptor is outside this Linux declaration's admitted set.
    RuleFormNotAccepted {
        operation: FirewallOperationKind,
        platform: FirewallIdentifier,
    },
    /// Presence-authorization slot form is unaccepted or violates the mandatory cross-slot relation (`SI-19`).
    PresenceSlotFormNotAccepted {
        operation: FirewallOperationKind,
        presence_form: FirewallPresenceSlotFormDescriptor,
    },
    /// Rule port range lies outside the configured Linux listening port-range envelope (`ST-06`).
    PortRangeOutsideAdmittedEnvelope {
        requested: FirewallPortRange,
        admitted_envelope: FirewallPortRange,
    },
}
