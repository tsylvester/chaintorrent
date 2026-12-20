//! Form-descriptor projections, output inheritance declarations, stage plan parameters, `resumable` member declaration constructor and accessors, and alert-view projections for [`super`].

use std::collections::BTreeSet;

use super::interface::{
    EscalationCrashRepetition, EscalationInheritedProperty, EscalationProtocolProfile,
    OperatorEscalationDomain, OperatorEscalationFinalityMode, OperatorEscalationIdentifier,
    OperatorEscalationIncidentKind, OperatorEscalationInnerDependencyKind,
    OperatorEscalationInputSlot,
};
use super::interface_error::OperatorEscalationDeclarationError;
use super::interface_forms_and_products::{
    EscalationDiagnosticContext, EscalationOutputFieldInheritance,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertFormDescriptorAdmissionReturn,
    OperatorEscalationAlertView, OperatorEscalationMemberDeclaration,
    OperatorEscalationMemberDeclarationParams, OperatorEscalationMemberDeclarationReturn,
    OperatorEscalationPlanParams, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptFormDescriptorAdmissionReturn,
    OperatorEscalationTypedDeclarationParams,
};

const RECEIPT_INHERITED_FIELD_BINDINGS: [EscalationOutputFieldInheritance; 2] = [
    EscalationOutputFieldInheritance {
        source_slot: OperatorEscalationInputSlot::IncidentAlert,
        property: EscalationInheritedProperty::IncidentKind,
    },
    EscalationOutputFieldInheritance {
        source_slot: OperatorEscalationInputSlot::IncidentAlert,
        property: EscalationInheritedProperty::ProtocolProfile,
    },
];

impl OperatorEscalationAlertFormDescriptor {
    /// All closed [`OperatorEscalationAlertFormDescriptor`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=6_u8`) order.
    pub const ALL: [Self; 6] = [
        Self::HostProcessUnresolvableLease,
        Self::EvmProtocolUnresolvableLease,
        Self::ChainPqProtocolUnresolvableLease,
        Self::HostProcessCompensationAlert,
        Self::EvmProtocolCompensationAlert,
        Self::ChainPqProtocolCompensationAlert,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this alert form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HostProcessUnresolvableLease => "alert_host_process_unresolvable_lease",
            Self::EvmProtocolUnresolvableLease => "alert_evm_protocol_unresolvable_lease",
            Self::ChainPqProtocolUnresolvableLease => "alert_chain_pq_protocol_unresolvable_lease",
            Self::HostProcessCompensationAlert => "alert_host_process_compensation_failure",
            Self::EvmProtocolCompensationAlert => "alert_evm_protocol_compensation_failure",
            Self::ChainPqProtocolCompensationAlert => {
                "alert_chain_pq_protocol_compensation_failure"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`) for this alert form descriptor.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HostProcessUnresolvableLease => 1_u8,
            Self::EvmProtocolUnresolvableLease => 2_u8,
            Self::ChainPqProtocolUnresolvableLease => 3_u8,
            Self::HostProcessCompensationAlert => 4_u8,
            Self::EvmProtocolCompensationAlert => 5_u8,
            Self::ChainPqProtocolCompensationAlert => 6_u8,
        }
    }

    /// Admits boundary text into [`OperatorEscalationAlertFormDescriptor`] by scanning [`Self::ALL`].
    pub fn try_from_name(name: &str) -> OperatorEscalationAlertFormDescriptorAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(OperatorEscalationDeclarationError::UnknownIdentifierName {
            domain: OperatorEscalationDomain::AlertForm,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`OperatorEscalationAlertFormDescriptor`] by scanning [`Self::ALL`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> OperatorEscalationAlertFormDescriptorAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(OperatorEscalationDeclarationError::UnknownWireCode {
            domain: OperatorEscalationDomain::AlertForm,
            wire_code,
        })
    }

    /// Extracts the [`OperatorEscalationIncidentKind`] fixed by this alert form descriptor.
    #[must_use]
    pub const fn incident_kind(self) -> OperatorEscalationIncidentKind {
        match self {
            Self::HostProcessUnresolvableLease
            | Self::EvmProtocolUnresolvableLease
            | Self::ChainPqProtocolUnresolvableLease => {
                OperatorEscalationIncidentKind::UnresolvableLease
            }
            Self::HostProcessCompensationAlert
            | Self::EvmProtocolCompensationAlert
            | Self::ChainPqProtocolCompensationAlert => {
                OperatorEscalationIncidentKind::CompensationFailure
            }
        }
    }

    /// Extracts the [`EscalationProtocolProfile`] fixed by this alert form descriptor.
    #[must_use]
    pub const fn protocol_profile(self) -> EscalationProtocolProfile {
        match self {
            Self::HostProcessUnresolvableLease | Self::HostProcessCompensationAlert => {
                EscalationProtocolProfile::HostOnly
            }
            Self::EvmProtocolUnresolvableLease | Self::EvmProtocolCompensationAlert => {
                EscalationProtocolProfile::BaseEvm
            }
            Self::ChainPqProtocolUnresolvableLease | Self::ChainPqProtocolCompensationAlert => {
                EscalationProtocolProfile::ChainPq
            }
        }
    }

    /// Resolves the unique [`OperatorEscalationAlertFormDescriptor`] for `(incident_kind, protocol_profile)` without reading payload values.
    #[must_use]
    pub const fn resolve(
        incident_kind: OperatorEscalationIncidentKind,
        protocol_profile: EscalationProtocolProfile,
    ) -> Self {
        match (incident_kind, protocol_profile) {
            (
                OperatorEscalationIncidentKind::UnresolvableLease,
                EscalationProtocolProfile::HostOnly,
            ) => Self::HostProcessUnresolvableLease,
            (
                OperatorEscalationIncidentKind::UnresolvableLease,
                EscalationProtocolProfile::BaseEvm,
            ) => Self::EvmProtocolUnresolvableLease,
            (
                OperatorEscalationIncidentKind::UnresolvableLease,
                EscalationProtocolProfile::ChainPq,
            ) => Self::ChainPqProtocolUnresolvableLease,
            (
                OperatorEscalationIncidentKind::CompensationFailure,
                EscalationProtocolProfile::HostOnly,
            ) => Self::HostProcessCompensationAlert,
            (
                OperatorEscalationIncidentKind::CompensationFailure,
                EscalationProtocolProfile::BaseEvm,
            ) => Self::EvmProtocolCompensationAlert,
            (
                OperatorEscalationIncidentKind::CompensationFailure,
                EscalationProtocolProfile::ChainPq,
            ) => Self::ChainPqProtocolCompensationAlert,
        }
    }
}

impl TryFrom<&str> for OperatorEscalationAlertFormDescriptor {
    type Error = OperatorEscalationDeclarationError;

    fn try_from(value: &str) -> OperatorEscalationAlertFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OperatorEscalationAlertFormDescriptor {
    type Error = OperatorEscalationDeclarationError;

    fn try_from(value: u8) -> OperatorEscalationAlertFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl OperatorEscalationReceiptFormDescriptor {
    /// All closed [`OperatorEscalationReceiptFormDescriptor`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=6_u8`) order.
    pub const ALL: [Self; 6] = [
        Self::HostUnresolvableLeaseRecorded,
        Self::EvmUnresolvableLeaseRecorded,
        Self::ChainPqUnresolvableLeaseRecorded,
        Self::HostCompensationAlertDispatched,
        Self::EvmCompensationAlertDispatched,
        Self::ChainPqCompensationAlertDispatched,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this receipt form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HostUnresolvableLeaseRecorded => "receipt_host_unresolvable_lease_recorded",
            Self::EvmUnresolvableLeaseRecorded => "receipt_evm_unresolvable_lease_recorded",
            Self::ChainPqUnresolvableLeaseRecorded => {
                "receipt_chain_pq_unresolvable_lease_recorded"
            }
            Self::HostCompensationAlertDispatched => "receipt_host_compensation_alert_dispatched",
            Self::EvmCompensationAlertDispatched => "receipt_evm_compensation_alert_dispatched",
            Self::ChainPqCompensationAlertDispatched => {
                "receipt_chain_pq_compensation_alert_dispatched"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`) for this receipt form descriptor.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HostUnresolvableLeaseRecorded => 1_u8,
            Self::EvmUnresolvableLeaseRecorded => 2_u8,
            Self::ChainPqUnresolvableLeaseRecorded => 3_u8,
            Self::HostCompensationAlertDispatched => 4_u8,
            Self::EvmCompensationAlertDispatched => 5_u8,
            Self::ChainPqCompensationAlertDispatched => 6_u8,
        }
    }

    /// Admits boundary text into [`OperatorEscalationReceiptFormDescriptor`] by scanning [`Self::ALL`].
    pub fn try_from_name(name: &str) -> OperatorEscalationReceiptFormDescriptorAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(OperatorEscalationDeclarationError::UnknownIdentifierName {
            domain: OperatorEscalationDomain::ReceiptForm,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`OperatorEscalationReceiptFormDescriptor`] by scanning [`Self::ALL`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> OperatorEscalationReceiptFormDescriptorAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(OperatorEscalationDeclarationError::UnknownWireCode {
            domain: OperatorEscalationDomain::ReceiptForm,
            wire_code,
        })
    }

    /// Computes the output [`OperatorEscalationReceiptFormDescriptor`] corresponding 1-to-1 to `alert_form`.
    #[must_use]
    pub const fn from_alert_form(alert_form: OperatorEscalationAlertFormDescriptor) -> Self {
        match alert_form {
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
                Self::HostUnresolvableLeaseRecorded
            }
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease => {
                Self::EvmUnresolvableLeaseRecorded
            }
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease => {
                Self::ChainPqUnresolvableLeaseRecorded
            }
            OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert => {
                Self::HostCompensationAlertDispatched
            }
            OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert => {
                Self::EvmCompensationAlertDispatched
            }
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => {
                Self::ChainPqCompensationAlertDispatched
            }
        }
    }

    /// Extracts the [`OperatorEscalationIncidentKind`] fixed by this receipt form descriptor.
    #[must_use]
    pub const fn incident_kind(self) -> OperatorEscalationIncidentKind {
        match self {
            Self::HostUnresolvableLeaseRecorded
            | Self::EvmUnresolvableLeaseRecorded
            | Self::ChainPqUnresolvableLeaseRecorded => {
                OperatorEscalationIncidentKind::UnresolvableLease
            }
            Self::HostCompensationAlertDispatched
            | Self::EvmCompensationAlertDispatched
            | Self::ChainPqCompensationAlertDispatched => {
                OperatorEscalationIncidentKind::CompensationFailure
            }
        }
    }

    /// Extracts the [`EscalationProtocolProfile`] fixed by this receipt form descriptor.
    #[must_use]
    pub const fn protocol_profile(self) -> EscalationProtocolProfile {
        match self {
            Self::HostUnresolvableLeaseRecorded | Self::HostCompensationAlertDispatched => {
                EscalationProtocolProfile::HostOnly
            }
            Self::EvmUnresolvableLeaseRecorded | Self::EvmCompensationAlertDispatched => {
                EscalationProtocolProfile::BaseEvm
            }
            Self::ChainPqUnresolvableLeaseRecorded | Self::ChainPqCompensationAlertDispatched => {
                EscalationProtocolProfile::ChainPq
            }
        }
    }

    /// Returns the static strictly ascending non-repeating output inheritance bindings from [`OperatorEscalationInputSlot::IncidentAlert`].
    #[must_use]
    pub const fn inherited_field_bindings(self) -> &'static [EscalationOutputFieldInheritance] {
        match self {
            Self::HostUnresolvableLeaseRecorded
            | Self::EvmUnresolvableLeaseRecorded
            | Self::ChainPqUnresolvableLeaseRecorded
            | Self::HostCompensationAlertDispatched
            | Self::EvmCompensationAlertDispatched
            | Self::ChainPqCompensationAlertDispatched => &RECEIPT_INHERITED_FIELD_BINDINGS,
        }
    }
}

impl TryFrom<&str> for OperatorEscalationReceiptFormDescriptor {
    type Error = OperatorEscalationDeclarationError;

    fn try_from(value: &str) -> OperatorEscalationReceiptFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OperatorEscalationReceiptFormDescriptor {
    type Error = OperatorEscalationDeclarationError;

    fn try_from(value: u8) -> OperatorEscalationReceiptFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl OperatorEscalationPlanParams {
    /// Computes the expected [`OperatorEscalationAlertFormDescriptor`] from plan parameters alone.
    #[must_use]
    pub const fn expected_alert_form(self) -> OperatorEscalationAlertFormDescriptor {
        OperatorEscalationAlertFormDescriptor::resolve(
            self.expected_incident_kind,
            self.expected_protocol_profile,
        )
    }

    /// Computes the expected [`OperatorEscalationReceiptFormDescriptor`] from plan parameters alone.
    #[must_use]
    pub const fn expected_receipt_form(self) -> OperatorEscalationReceiptFormDescriptor {
        OperatorEscalationReceiptFormDescriptor::from_alert_form(self.expected_alert_form())
    }
}

impl OperatorEscalationIdentifier {
    /// Returns the canonical `Resumable` [`OperatorEscalationMemberDeclarationParams`] for this member identifier.
    #[must_use]
    pub fn canonical_declaration_params(self) -> OperatorEscalationMemberDeclarationParams {
        match self {
            Self::Ipc => OperatorEscalationMemberDeclarationParams {
                identifier: Self::Ipc,
                accepted_incident_alert_forms: BTreeSet::from(
                    OperatorEscalationAlertFormDescriptor::ALL,
                ),
                requires_cross_slot_relation: false,
                declared_inner_dependencies: BTreeSet::from(
                    OperatorEscalationInnerDependencyKind::ALL,
                ),
                performs_irreversible_side_effect: true,
                finality_mode: OperatorEscalationFinalityMode::Resumable,
                crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
                can_fail_after_plan_admission: true,
                refusal_can_follow_own_effect: false,
            },
        }
    }

    /// Returns the canonical `Resumable` [`OperatorEscalationMemberDeclaration`] for this member identifier infallibly via [`OperatorEscalationMemberDeclaration::new`].
    #[must_use]
    pub fn canonical_declaration(self) -> OperatorEscalationMemberDeclaration {
        match self {
            Self::Ipc => {
                let mut additional_accepted_alert_forms =
                    BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL);
                additional_accepted_alert_forms
                    .remove(&OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease);
                OperatorEscalationMemberDeclaration::new(OperatorEscalationTypedDeclarationParams {
                    identifier: Self::Ipc,
                    primary_accepted_alert_form:
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    additional_accepted_alert_forms,
                    declared_inner_dependencies: BTreeSet::from(
                        OperatorEscalationInnerDependencyKind::ALL,
                    ),
                    crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
                    can_fail_after_plan_admission: true,
                })
            }
        }
    }
}

impl OperatorEscalationMemberDeclaration {
    /// Seals a non-empty accepted alert-form set and declared inner dependencies from [`OperatorEscalationTypedDeclarationParams`] together with single-inhabitant `Resumable` family invariants infallibly.
    #[must_use]
    pub fn new(params: OperatorEscalationTypedDeclarationParams) -> Self {
        let mut accepted_incident_alert_forms = params.additional_accepted_alert_forms;
        accepted_incident_alert_forms.insert(params.primary_accepted_alert_form);
        Self {
            identifier: params.identifier,
            accepted_incident_alert_forms,
            requires_cross_slot_relation: false,
            declared_inner_dependencies: params.declared_inner_dependencies,
            performs_irreversible_side_effect: true,
            finality_mode: OperatorEscalationFinalityMode::Resumable,
            crash_repetition: params.crash_repetition,
            can_fail_after_plan_admission: params.can_fail_after_plan_admission,
            refusal_can_follow_own_effect: false,
        }
    }

    /// Validates non-empty accepted forms, single-slot relation invariant, irreversible side-effect requirement, `Resumable` finality, and `refusal_can_follow_own_effect == false`.
    pub fn try_new(
        params: OperatorEscalationMemberDeclarationParams,
    ) -> OperatorEscalationMemberDeclarationReturn {
        if params.accepted_incident_alert_forms.is_empty() {
            return Err(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms);
        }
        if params.requires_cross_slot_relation {
            return Err(
                OperatorEscalationDeclarationError::CrossSlotRelationUnsupportedForSingleSlotFamily,
            );
        }
        if !params.performs_irreversible_side_effect {
            return Err(OperatorEscalationDeclarationError::IrreversibleSideEffectRequired);
        }
        match params.finality_mode {
            OperatorEscalationFinalityMode::Resumable => {}
            OperatorEscalationFinalityMode::Compensable
            | OperatorEscalationFinalityMode::Terminal => {
                return Err(
                    OperatorEscalationDeclarationError::NonResumableFinalityMode {
                        attempted_mode: params.finality_mode,
                    },
                );
            }
        }
        if params.refusal_can_follow_own_effect {
            return Err(
                OperatorEscalationDeclarationError::RefusalAfterOwnEffectForbiddenForResumableFinality,
            );
        }
        Ok(Self {
            identifier: params.identifier,
            accepted_incident_alert_forms: params.accepted_incident_alert_forms,
            requires_cross_slot_relation: params.requires_cross_slot_relation,
            declared_inner_dependencies: params.declared_inner_dependencies,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            finality_mode: params.finality_mode,
            crash_repetition: params.crash_repetition,
            can_fail_after_plan_admission: params.can_fail_after_plan_admission,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Returns the declared [`OperatorEscalationIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> OperatorEscalationIdentifier {
        self.identifier
    }

    /// Borrows the non-empty ordered `BTreeSet` of accepted [`OperatorEscalationAlertFormDescriptor`] values.
    #[must_use]
    pub const fn accepted_incident_alert_forms(
        &self,
    ) -> &BTreeSet<OperatorEscalationAlertFormDescriptor> {
        &self.accepted_incident_alert_forms
    }

    /// Evaluates whether `form` is accepted on [`OperatorEscalationInputSlot::IncidentAlert`].
    #[must_use]
    pub fn accepts_alert_form(&self, form: OperatorEscalationAlertFormDescriptor) -> bool {
        self.accepted_incident_alert_forms.contains(&form)
    }

    /// Evaluates whether `plan_params.expected_alert_form()` is accepted by this member declaration.
    #[must_use]
    pub fn admits_plan_params(&self, plan_params: OperatorEscalationPlanParams) -> bool {
        self.accepts_alert_form(plan_params.expected_alert_form())
    }

    /// Returns whether acceptance requires a cross-slot relation (`false`).
    #[must_use]
    pub const fn requires_cross_slot_relation(&self) -> bool {
        self.requires_cross_slot_relation
    }

    /// Borrows the ordered `BTreeSet` of declared inner family/port dependencies ([`OperatorEscalationInnerDependencyKind`]).
    #[must_use]
    pub const fn declared_inner_dependencies(
        &self,
    ) -> &BTreeSet<OperatorEscalationInnerDependencyKind> {
        &self.declared_inner_dependencies
    }

    /// Returns whether this member declares any inner family/port dependencies (`!self.declared_inner_dependencies.is_empty()`).
    #[must_use]
    pub fn has_inner_family_selections(&self) -> bool {
        !self.declared_inner_dependencies.is_empty()
    }

    /// Returns whether invoking this port performs a durable irreversible external effect (`true`).
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Returns the validated finality mode ([`OperatorEscalationFinalityMode::Resumable`]).
    #[must_use]
    pub const fn finality_mode(&self) -> OperatorEscalationFinalityMode {
        self.finality_mode
    }

    /// Returns the declared [`EscalationCrashRepetition`] mode.
    #[must_use]
    pub const fn crash_repetition(&self) -> EscalationCrashRepetition {
        self.crash_repetition
    }

    /// Returns whether runtime failure or value refusal can occur after plan admission.
    #[must_use]
    pub const fn can_fail_after_plan_admission(&self) -> bool {
        self.can_fail_after_plan_admission
    }

    /// Returns whether a value refusal can follow this stage's own irreversible effect (`false`).
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}

impl OperatorEscalationAlertView {
    /// Projects the [`OperatorEscalationAlertFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> OperatorEscalationAlertFormDescriptor {
        match self {
            Self::HostProcessUnresolvableLease(_) => {
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease
            }
            Self::EvmProtocolUnresolvableLease(_) => {
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease
            }
            Self::ChainPqProtocolUnresolvableLease(_) => {
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease
            }
            Self::HostProcessCompensationAlert(_) => {
                OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert
            }
            Self::EvmProtocolCompensationAlert(_) => {
                OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert
            }
            Self::ChainPqProtocolCompensationAlert(_) => {
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert
            }
        }
    }

    /// Borrows the inner [`EscalationDiagnosticContext`] carried by this view variant.
    #[must_use]
    pub const fn diagnostic(&self) -> &EscalationDiagnosticContext {
        match self {
            Self::HostProcessUnresolvableLease(v) => &v.diagnostic,
            Self::EvmProtocolUnresolvableLease(v) | Self::ChainPqProtocolUnresolvableLease(v) => {
                &v.diagnostic
            }
            Self::HostProcessCompensationAlert(v) => &v.diagnostic,
            Self::EvmProtocolCompensationAlert(v) | Self::ChainPqProtocolCompensationAlert(v) => {
                &v.diagnostic
            }
        }
    }
}
