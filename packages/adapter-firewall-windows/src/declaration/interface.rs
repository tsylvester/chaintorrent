//! Public constants, four-slot standalone declaration types, and return/function-pointer aliases for [`super`].

use firewall_port::declaration::{
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallFinalityMode,
    FirewallIdentifier, FirewallMemberDeclarationReturn, FirewallPresenceSlotFormDescriptor,
    FirewallRefusalPosture,
};

use crate::settings::{WINDOWS_FIREWALL_TARGET_PLATFORM, WindowsFirewallSettings};

/// Compile-time fixed host firewall member identifier for the Windows Defender Firewall adapter ([`FirewallIdentifier::Windows`]).
pub const WINDOWS_FIREWALL_IDENTIFIER: FirewallIdentifier = WINDOWS_FIREWALL_TARGET_PLATFORM;

/// All accepted presence-authorization slot forms for Windows Defender Firewall operations (`AbsentForReadOnlyQuery`, `SingleUsePresenceNonce32`, `SingleUsePresenceNonce64`).
pub const WINDOWS_FIREWALL_ACCEPTED_PRESENCE_FORMS: [FirewallPresenceSlotFormDescriptor; 3] =
    FirewallPresenceSlotFormDescriptor::ALL;

/// Mandatory cross-slot relation requiring single-use presence confirmation on mutations and forbidding it on read-only queries (`SI-19`).
pub const WINDOWS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS: [FirewallCrossSlotRelation; 1] =
    [FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence];

/// Supported irreversibility finality modes for Windows Defender Firewall mutations in strictly ascending `Ord` order (omitting `terminal`).
pub const WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES: [FirewallFinalityMode; 2] = [
    FirewallFinalityMode::Compensable,
    FirewallFinalityMode::Resumable,
];

/// Supported crash-repetition recovery postures for Windows Defender Firewall operations in strictly ascending `Ord` order.
pub const WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS: [FirewallCrashRepetitionBehavior; 2] = [
    FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
    FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
];

/// Post-admission refusal posture for Windows Defender Firewall: pre-effect validation ahead of host rule mutation, compatible with both `Compensable` and `Resumable` finality.
pub const WINDOWS_FIREWALL_REFUSAL_POSTURE: FirewallRefusalPosture =
    FirewallRefusalPosture::PreEffectRefusalOnly;

/// Count of nested inner family selections declared by the Windows Defender Firewall adapter (`0`).
pub const WINDOWS_FIREWALL_INNER_FAMILY_SELECTION_COUNT: usize = 0;

/// Minimum `max_explicit_range_ports` required to declare [`firewall_port::declaration::FirewallPortSelectionMode::ExplicitRange`] (`2_u16`).
pub const WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS: u16 = 2_u16;

/// Fieldless dependency slot for [`super::windows_firewall_declaration`] (pure pre-fold declaration construction calls zero collaborators).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallDeclarationDeps {}

/// Fieldless parameter slot for [`super::windows_firewall_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallDeclarationParams {}

/// Trusted payload slot for [`super::windows_firewall_declaration`] carrying validated [`WindowsFirewallSettings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallDeclarationPayload {
    /// Validated Windows Defender Firewall settings narrowed by [`crate::settings`].
    pub settings: WindowsFirewallSettings,
}

/// Two-arm return type for [`super::windows_firewall_declaration`].
pub type WindowsFirewallDeclarationReturn = FirewallMemberDeclarationReturn;

/// Standalone function-pointer signature for [`super::windows_firewall_declaration`].
pub type WindowsFirewallDeclarationFn = fn(
    &WindowsFirewallDeclarationDeps,
    WindowsFirewallDeclarationParams,
    WindowsFirewallDeclarationPayload,
) -> WindowsFirewallDeclarationReturn;
