//! Public non-configurable macOS declaration constants and four-slot declaration builder types for [`super`].

use firewall_port::declaration::{
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallFinalityMode,
    FirewallIdentifier, FirewallMemberDeclarationReturn, FirewallPresenceSlotFormDescriptor,
    FirewallRefusalPosture,
};

use crate::settings::{MACOS_FIREWALL_PLATFORM, MacosFirewallSettings};

/// Fixed macOS host firewall member identifier (`FirewallIdentifier::Macos`).
pub const MACOS_FIREWALL_DECLARATION_IDENTIFIER: FirewallIdentifier = MACOS_FIREWALL_PLATFORM;

/// Fixed macOS host firewall refusal posture failing closed ahead of any host firewall mutation (`SI-19`).
pub const MACOS_FIREWALL_REFUSAL_POSTURE: FirewallRefusalPosture =
    FirewallRefusalPosture::PreEffectRefusalOnly;

/// Fixed macOS host firewall finality modes in strictly ascending `Ord` order (`Compensable`, `Resumable`).
pub const MACOS_FIREWALL_SUPPORTED_FINALITY_MODES: [FirewallFinalityMode; 2] = [
    FirewallFinalityMode::Compensable,
    FirewallFinalityMode::Resumable,
];

/// Fixed macOS host firewall crash-repetition behaviors covering irreversible mutations and read-only queries.
pub const MACOS_FIREWALL_SUPPORTED_CRASH_REPETITIONS: [FirewallCrashRepetitionBehavior; 2] = [
    FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
    FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
];

/// Fixed macOS host firewall presence-authorization slot forms in strictly ascending `Ord` order (`SI-19`).
pub const MACOS_FIREWALL_ACCEPTED_PRESENCE_FORMS: [FirewallPresenceSlotFormDescriptor; 3] = [
    FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
    FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
    FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
];

/// Fixed mandatory cross-slot relation enforcing single-use presence on mutations and forbidding presence on read-only queries (`SI-19`).
pub const MACOS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS: [FirewallCrossSlotRelation; 1] =
    [FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence];

/// Fixed count of inner family selections declared by macOS host firewall adapters (`0`).
pub const MACOS_FIREWALL_INNER_FAMILY_SELECTION_COUNT: usize = 0;

/// Minimum `max_explicit_port_span` required to admit `FirewallPortSelectionMode::ExplicitRange` (`2_u16`, `ST-06`).
pub const MIN_MACOS_EXPLICIT_RANGE_PORTS: u16 = 2_u16;

/// Fieldless collaborator slot for [`super::declare_macos_firewall_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareMacosFirewallMemberDeps {}

/// Fieldless parameter slot for [`super::declare_macos_firewall_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareMacosFirewallMemberParams {}

/// Validated settings payload for [`super::declare_macos_firewall_member`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareMacosFirewallMemberPayload {
    /// Already-admitted macOS host firewall adapter settings value object.
    pub settings: MacosFirewallSettings,
}

/// Direct two-arm return type for [`super::declare_macos_firewall_member`].
pub type DeclareMacosFirewallMemberReturn = FirewallMemberDeclarationReturn;

/// Standalone function-pointer alias for [`super::declare_macos_firewall_member`].
pub type DeclareMacosFirewallMemberFn = fn(
    &DeclareMacosFirewallMemberDeps,
    DeclareMacosFirewallMemberParams,
    DeclareMacosFirewallMemberPayload,
) -> DeclareMacosFirewallMemberReturn;
