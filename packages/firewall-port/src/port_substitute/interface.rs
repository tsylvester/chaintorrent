//! Public constants, closed identifiers, error surfaces, stateful [`FirewallPortSubstitute`], subject-factory traits, and four-slot port-contract runner types for [`super`].

pub use super::interface_contract::{
    FirewallPortContractDeps, FirewallPortContractParams, FirewallPortContractPayload,
    FirewallPortContractSuccessReturn, FirewallSubstituteSubjectFactory,
    FirewallSubstituteSubjectFactoryConstructorParams, IFirewallPortContractSubjectFactory,
    PrepareFirewallContractSubjectParams, PrepareFirewallContractSubjectPayload,
    PreparedFirewallContractSubject, RunFirewallPortContractFn,
    SharedFirewallPortContractSubjectFactory,
};
pub use super::interface_identifiers_and_errors::{
    AdvanceFirewallSubstituteClockReturn, FirewallClockFailureDetail, FirewallPortContractCheck,
    FirewallPortContractCheckAdmissionReturn, FirewallPortContractError,
    FirewallPortContractFailureDetail, FirewallPortContractFuture, FirewallPortContractReturn,
    FirewallPortSubstituteTryNewReturn, FirewallSubjectFailureDetail,
    FirewallSubstituteControlError, FirewallSubstituteDomain,
    FirewallSubstituteDomainAdmissionReturn, FirewallSubstituteIdentifierError,
    FirewallSubstituteMemberError, FirewallSubstituteSetupError, FirewallSubstituteState,
    FirewallSubstituteStateAdmissionReturn, FirewallSubstituteSubjectFactoryTryNewReturn,
    FirewallUnexpectedCallErrorDetail, FirewallUnexpectedReconcileErrorDetail,
    PrepareFirewallContractSubjectFuture, PrepareFirewallContractSubjectReturn,
    SeedFirewallHostRuleReturn, StageFirewallInFlightSpecReturn,
};
pub use super::interface_substitute::{
    AdvanceFirewallSubstituteClockParams, AdvanceFirewallSubstituteClockPayload,
    FirewallPortSubstitute, FirewallPortSubstituteConstructorParams,
    FirewallSubstituteClockAdvanced, FirewallSubstituteFromFactoryParams,
    FirewallSubstituteRuleSnapshot, FirewallSubstituteSnapshot,
    FirewallSubstituteStateTransitioned, InspectFirewallSubstituteSnapshotParams,
    InspectFirewallSubstituteSnapshotPayload, OverrideSubstituteHandleStateParams,
    OverrideSubstituteHandleStatePayload, SeedFirewallHostRuleParams, SeedFirewallHostRulePayload,
    StageFirewallInFlightSpecParams, StageFirewallInFlightSpecPayload,
    TransitionFirewallSubstituteStateParams, TransitionFirewallSubstituteStatePayload,
};

/// Fixed `256`-bit `SecretFormDescriptor::WrappingKey` byte length (`32`) required by [`FirewallSubstituteSubjectFactory`] for backing `IdempotencyStorePortSubstitute` instances.
pub const FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES: usize = 32;

/// Canonical [`idempotency_store_port::declaration::InputFingerprintSlot`] index holding the [`crate::declaration::FirewallRuleSpec`] keyed digest (`0_u16`).
pub const FIREWALL_SUBSTITUTE_RULE_DIGEST_SLOT_INDEX: u16 = 0_u16;

/// Canonical [`idempotency_store_port::declaration::InputFingerprintSlot`] index holding the [`crate::declaration::FirewallPresenceNonce`] keyed digest (`1_u16`).
pub const FIREWALL_SUBSTITUTE_PRESENCE_DIGEST_SLOT_INDEX: u16 = 1_u16;
