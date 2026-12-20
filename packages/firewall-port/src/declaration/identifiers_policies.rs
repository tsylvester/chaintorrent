//! Privilege, finality, crash-repetition, refusal-posture, slot, presence-form, cross-slot, inherited-field, and rule-status identifier implementations for [`super`].

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use super::identifiers::admit_by_name;
use super::interface::{
    FIREWALL_PRESENCE_NONCE_BYTES, FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActivePresenceForm,
    FirewallActivePresenceFormAdmissionReturn, FirewallCrashRepetitionBehavior,
    FirewallCrashRepetitionBehaviorAdmissionReturn, FirewallCrossSlotRelation,
    FirewallCrossSlotRelationAdmissionReturn, FirewallDeclarationError, FirewallDomain,
    FirewallFinalityMode, FirewallFinalityModeAdmissionReturn, FirewallInheritedFormField,
    FirewallInheritedFormFieldAdmissionReturn, FirewallInputSlot, FirewallInputSlotAdmissionReturn,
    FirewallOutputSlot, FirewallOutputSlotAdmissionReturn, FirewallPresenceSlotFormDescriptor,
    FirewallPresenceSlotFormDescriptorAdmissionReturn, FirewallPresenceSlotFormNarrowing,
    FirewallPrivilegeScope, FirewallPrivilegeScopeAdmissionReturn, FirewallRefusalPosture,
    FirewallRefusalPostureAdmissionReturn, FirewallRuleAppliedStatus,
    FirewallRuleAppliedStatusAdmissionReturn, FirewallRuleFormDescriptor,
};

impl FirewallPrivilegeScope {
    /// Complete ordered array of all [`FirewallPrivilegeScope`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [
        Self::UnprivilegedApplicationPrompt,
        Self::ElevatedSystemRule,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnprivilegedApplicationPrompt => "unprivileged_application_prompt",
            Self::ElevatedSystemRule => "elevated_system_rule",
        }
    }

    /// Admits a canonical privilege-scope spelling into [`FirewallPrivilegeScope`].
    pub fn try_from_name(name: &str) -> FirewallPrivilegeScopeAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::PrivilegeScope, name)
    }
}

impl TryFrom<&str> for FirewallPrivilegeScope {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallPrivilegeScopeAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallFinalityMode {
    /// Complete ordered array of all [`FirewallFinalityMode`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Compensable, Self::Resumable];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
        }
    }

    /// Admits a canonical finality-mode spelling into [`FirewallFinalityMode`].
    pub fn try_from_name(name: &str) -> FirewallFinalityModeAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::FinalityMode, name)
    }
}

impl TryFrom<&str> for FirewallFinalityMode {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallFinalityModeAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallCrashRepetitionBehavior {
    /// Complete ordered array of all [`FirewallCrashRepetitionBehavior`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::LeaseFencedIdempotent, Self::ReadOnlySafeReplay];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LeaseFencedIdempotent => "lease_fenced_idempotent",
            Self::ReadOnlySafeReplay => "read_only_safe_replay",
        }
    }

    /// Admits a canonical crash-repetition spelling into [`FirewallCrashRepetitionBehavior`].
    pub fn try_from_name(name: &str) -> FirewallCrashRepetitionBehaviorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::CrashRepetitionBehavior,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallCrashRepetitionBehavior {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallCrashRepetitionBehaviorAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallRefusalPosture {
    /// Complete ordered array of all [`FirewallRefusalPosture`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::NoPostAdmissionRefusal,
        Self::PreEffectRefusalOnly,
        Self::RefusalMayFollowProvisionalEffect,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoPostAdmissionRefusal => "no_post_admission_refusal",
            Self::PreEffectRefusalOnly => "pre_effect_refusal_only",
            Self::RefusalMayFollowProvisionalEffect => "refusal_may_follow_provisional_effect",
        }
    }

    /// Admits a canonical refusal-posture spelling into [`FirewallRefusalPosture`].
    pub fn try_from_name(name: &str) -> FirewallRefusalPostureAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::RefusalPosture, name)
    }

    /// Reports whether the adapter member may raise a post-admission refusal.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::NoPostAdmissionRefusal => false,
            Self::PreEffectRefusalOnly | Self::RefusalMayFollowProvisionalEffect => true,
        }
    }

    /// Reports whether a post-admission refusal may follow a provisional host firewall mutation.
    #[must_use]
    pub const fn refusal_can_follow_effect(self) -> bool {
        match self {
            Self::NoPostAdmissionRefusal | Self::PreEffectRefusalOnly => false,
            Self::RefusalMayFollowProvisionalEffect => true,
        }
    }
}

impl TryFrom<&str> for FirewallRefusalPosture {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallRefusalPostureAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallInputSlot {
    /// Complete ordered array of all [`FirewallInputSlot`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::RuleSpec, Self::PresenceAuthorization];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuleSpec => "rule_spec",
            Self::PresenceAuthorization => "presence_authorization",
        }
    }

    /// Admits a canonical input-slot spelling into [`FirewallInputSlot`].
    pub fn try_from_name(name: &str) -> FirewallInputSlotAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::InputSlot, name)
    }
}

impl TryFrom<&str> for FirewallInputSlot {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallInputSlotAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallOutputSlot {
    /// Complete ordered array of all [`FirewallOutputSlot`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::RuleOutcome];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuleOutcome => "rule_outcome",
        }
    }

    /// Admits a canonical output-slot spelling into [`FirewallOutputSlot`].
    pub fn try_from_name(name: &str) -> FirewallOutputSlotAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::OutputSlot, name)
    }
}

impl TryFrom<&str> for FirewallOutputSlot {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallOutputSlotAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPresenceSlotFormDescriptor {
    /// Complete ordered array of all [`FirewallPresenceSlotFormDescriptor`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::AbsentForReadOnlyQuery,
        Self::SingleUsePresenceNonce32,
        Self::SingleUsePresenceNonce64,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AbsentForReadOnlyQuery => "absent_for_read_only_query",
            Self::SingleUsePresenceNonce32 => "single_use_presence_nonce_32",
            Self::SingleUsePresenceNonce64 => "single_use_presence_nonce_64",
        }
    }

    /// Admits a canonical presence-slot-form spelling into [`FirewallPresenceSlotFormDescriptor`].
    pub fn try_from_name(name: &str) -> FirewallPresenceSlotFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::PresenceSlotForm,
            name,
        )
    }

    /// Narrows `self` into read-only absence vs an active [`FirewallActivePresenceForm`].
    #[must_use]
    pub const fn into_narrowing(self) -> FirewallPresenceSlotFormNarrowing {
        match self {
            Self::AbsentForReadOnlyQuery => FirewallPresenceSlotFormNarrowing::Absent,
            Self::SingleUsePresenceNonce32 => FirewallPresenceSlotFormNarrowing::Active(
                FirewallActivePresenceForm::SingleUsePresenceNonce32,
            ),
            Self::SingleUsePresenceNonce64 => FirewallPresenceSlotFormNarrowing::Active(
                FirewallActivePresenceForm::SingleUsePresenceNonce64,
            ),
        }
    }

    /// Returns the declared single-use presence nonce byte length, or `None` for read-only absence.
    #[must_use]
    pub const fn declared_nonce_bytes(self) -> Option<usize> {
        match self.into_narrowing() {
            FirewallPresenceSlotFormNarrowing::Absent => None,
            FirewallPresenceSlotFormNarrowing::Active(active) => {
                Some(active.declared_nonce_bytes())
            }
        }
    }

    /// Projects `self` to its underlying [`SingleUseFormDescriptor`], or `None` for read-only absence.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self.into_narrowing() {
            FirewallPresenceSlotFormNarrowing::Absent => None,
            FirewallPresenceSlotFormNarrowing::Active(active) => {
                Some(active.single_use_form_descriptor())
            }
        }
    }
}

impl TryFrom<&str> for FirewallPresenceSlotFormDescriptor {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallPresenceSlotFormDescriptorAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallActivePresenceForm {
    /// Complete ordered array of all [`FirewallActivePresenceForm`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [
        Self::SingleUsePresenceNonce32,
        Self::SingleUsePresenceNonce64,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SingleUsePresenceNonce32 => "single_use_presence_nonce_32",
            Self::SingleUsePresenceNonce64 => "single_use_presence_nonce_64",
        }
    }

    /// Admits a canonical active-presence-form spelling into [`FirewallActivePresenceForm`].
    pub fn try_from_name(name: &str) -> FirewallActivePresenceFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::ActivePresenceForm,
            name,
        )
    }

    /// Infallibly widens `self` back to [`FirewallPresenceSlotFormDescriptor`].
    #[must_use]
    pub const fn into_slot_form(self) -> FirewallPresenceSlotFormDescriptor {
        match self {
            Self::SingleUsePresenceNonce32 => {
                FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32
            }
            Self::SingleUsePresenceNonce64 => {
                FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64
            }
        }
    }

    /// Returns the exact declared presence-nonce byte width (`32` or `64`).
    #[must_use]
    pub const fn declared_nonce_bytes(self) -> usize {
        match self {
            Self::SingleUsePresenceNonce32 => FIREWALL_PRESENCE_NONCE_BYTES,
            Self::SingleUsePresenceNonce64 => FIREWALL_PRESENCE_NONCE_WIDE_BYTES,
        }
    }

    /// Projects `self` to its canonical [`SingleUseFormDescriptor::PublicUnscoped`] descriptor.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor {
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: self.declared_nonce_bytes(),
        }
    }
}

impl TryFrom<&str> for FirewallActivePresenceForm {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallActivePresenceFormAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallCrossSlotRelation {
    /// Complete ordered array of all [`FirewallCrossSlotRelation`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::MutationRequiresSingleUsePresenceAndQueryForbidsPresence];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MutationRequiresSingleUsePresenceAndQueryForbidsPresence => {
                "mutation_requires_single_use_presence_and_query_forbids_presence"
            }
        }
    }

    /// Admits a canonical cross-slot-relation spelling into [`FirewallCrossSlotRelation`].
    pub fn try_from_name(name: &str) -> FirewallCrossSlotRelationAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::CrossSlotRelation,
            name,
        )
    }

    /// Evaluates whether `(rule_form, presence_form)` satisfies `self`.
    #[must_use]
    pub const fn is_satisfied_by(
        self,
        rule_form: FirewallRuleFormDescriptor,
        presence_form: FirewallPresenceSlotFormDescriptor,
    ) -> bool {
        match self {
            Self::MutationRequiresSingleUsePresenceAndQueryForbidsPresence => {
                rule_form.performs_irreversible_effect()
                    == presence_form.single_use_form_descriptor().is_some()
            }
        }
    }
}

impl TryFrom<&str> for FirewallCrossSlotRelation {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallCrossSlotRelationAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallInheritedFormField {
    /// Complete ordered array of all [`FirewallInheritedFormField`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::Platform,
        Self::Protocol,
        Self::PortSelectionMode,
        Self::InterfaceScope,
        Self::PortMappingPolicy,
        Self::ConsentPolicy,
        Self::PrivilegeScope,
        Self::PrincipalForm,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Protocol => "protocol",
            Self::PortSelectionMode => "port_selection_mode",
            Self::InterfaceScope => "interface_scope",
            Self::PortMappingPolicy => "port_mapping_policy",
            Self::ConsentPolicy => "consent_policy",
            Self::PrivilegeScope => "privilege_scope",
            Self::PrincipalForm => "principal_form",
        }
    }

    /// Admits a canonical inherited-form-field spelling into [`FirewallInheritedFormField`].
    pub fn try_from_name(name: &str) -> FirewallInheritedFormFieldAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::InheritedFormField,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallInheritedFormField {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallInheritedFormFieldAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallRuleAppliedStatus {
    /// Complete ordered array of all [`FirewallRuleAppliedStatus`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Absent,
        Self::Provisional,
        Self::CommittedActive,
        Self::CompensatedRemoved,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Provisional => "provisional",
            Self::CommittedActive => "committed_active",
            Self::CompensatedRemoved => "compensated_removed",
        }
    }

    /// Admits a canonical rule-applied-status spelling into [`FirewallRuleAppliedStatus`].
    pub fn try_from_name(name: &str) -> FirewallRuleAppliedStatusAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::RuleAppliedStatus,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallRuleAppliedStatus {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallRuleAppliedStatusAdmissionReturn {
        Self::try_from_name(name)
    }
}
