//! Validated [`super::IpcEndpointLabel`], [`super::IpcPlanParameters`], and [`super::IpcMemberDeclaration`] constructors and read-only accessors.

use std::collections::BTreeSet;

use super::interface::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcDeclarationDomain, IpcDeclarationError, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
    IpcEndpointLabelReturn, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcMemberDeclaration,
    IpcMemberDeclarationConstructorParams, IpcMemberDeclarationReturn, IpcOperationIdentifier,
    IpcPlanParameters, IpcPlanParametersConstructorParams, IpcPlanParametersReturn,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier, IpcSlotInheritanceRule,
    IpcSupplyChainThreatKind, MAX_IPC_DEADLINE_MILLIS, MAX_IPC_ENDPOINT_LABEL_BYTES,
    MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_IPC_DEADLINE_MILLIS,
    MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
};

impl IpcEndpointLabel {
    /// Validates and seals a canonical ASCII logical IPC endpoint label (`1..=128` bytes in `[a-zA-Z0-9._-]`, no leading/trailing `.` or `..`).
    pub fn try_new(params: IpcEndpointLabelConstructorParams) -> IpcEndpointLabelReturn {
        if params.label.is_empty() {
            return Err(IpcDeclarationError::EmptyEndpointLabel);
        }
        if params.label.len() > MAX_IPC_ENDPOINT_LABEL_BYTES {
            return Err(IpcDeclarationError::EndpointLabelExceedsMaximum {
                actual_bytes: params.label.len(),
                max_bytes: MAX_IPC_ENDPOINT_LABEL_BYTES,
            });
        }
        for (byte_index, &byte) in params.label.as_bytes().iter().enumerate() {
            let allowed =
                byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-';
            if !allowed {
                return Err(IpcDeclarationError::InvalidEndpointLabelByte { byte_index });
            }
        }
        if params.label.starts_with('.')
            || params.label.ends_with('.')
            || params.label.contains("..")
        {
            return Err(IpcDeclarationError::EndpointLabelTraversalRefused);
        }
        Ok(Self {
            label: params.label,
        })
    }

    /// Borrows the validated canonical logical endpoint label slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.label
    }
}

impl IpcPlanParameters {
    /// Validates handle-scoped frame bounds, non-empty tier-bounded operations, exact presence surface/TTL pairing, and deadlines.
    pub fn try_new(params: IpcPlanParametersConstructorParams) -> IpcPlanParametersReturn {
        let frame_bound = params.frame_bound.validate()?;
        if params.allowed_operations.is_empty() {
            return Err(IpcDeclarationError::EmptyOperationSet);
        }
        for &operation in &params.allowed_operations {
            let required_tier = operation.required_authority_tier();
            if !params
                .max_caller_authority_tier
                .satisfies_required_tier(required_tier)
            {
                return Err(IpcDeclarationError::OperationExceedsAuthorityTier {
                    operation,
                    required_tier,
                    actual_tier: params.max_caller_authority_tier,
                });
            }
        }
        match params.max_caller_authority_tier {
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                if params.required_presence_surfaces.is_empty() {
                    return Err(IpcDeclarationError::MissingPresenceSurfaceForEscalation);
                }
                let Some(ttl_millis) = params.presence_ttl_millis else {
                    return Err(IpcDeclarationError::MissingPresenceTtlForEscalation);
                };
                if !(MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=MAX_PRESENCE_CONFIRMATION_TTL_MILLIS)
                    .contains(&ttl_millis)
                {
                    return Err(IpcDeclarationError::PresenceTtlOutOfRange {
                        ttl_millis,
                        min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
                        max_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
                    });
                }
            }
            IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal => {
                if !params.required_presence_surfaces.is_empty() {
                    return Err(IpcDeclarationError::UnexpectedPresenceSurfaceWithoutEscalation);
                }
                if params.presence_ttl_millis.is_some() {
                    return Err(IpcDeclarationError::UnexpectedPresenceTtlWithoutEscalation);
                }
            }
        }
        if !(MIN_IPC_DEADLINE_MILLIS..=MAX_IPC_DEADLINE_MILLIS)
            .contains(&params.request_deadline_millis)
        {
            return Err(IpcDeclarationError::RequestDeadlineOutOfRange {
                deadline_millis: params.request_deadline_millis,
                min_millis: MIN_IPC_DEADLINE_MILLIS,
                max_millis: MAX_IPC_DEADLINE_MILLIS,
            });
        }
        Ok(Self {
            endpoint_label: params.endpoint_label,
            frame_bound,
            allowed_operations: params.allowed_operations,
            max_caller_authority_tier: params.max_caller_authority_tier,
            required_presence_surfaces: params.required_presence_surfaces,
            presence_ttl_millis: params.presence_ttl_millis,
            request_deadline_millis: params.request_deadline_millis,
        })
    }

    /// Borrows the validated logical endpoint label.
    #[must_use]
    pub const fn endpoint_label(&self) -> &IpcEndpointLabel {
        &self.endpoint_label
    }

    /// Returns the validated pre-parse frame bound form descriptor.
    #[must_use]
    pub const fn frame_bound(&self) -> IpcFrameBoundFormDescriptor {
        self.frame_bound
    }

    /// Borrows the allowed operation set granted to this handle.
    #[must_use]
    pub const fn allowed_operations(&self) -> &BTreeSet<IpcOperationIdentifier> {
        &self.allowed_operations
    }

    /// Returns the maximum caller authority tier granted to this handle.
    #[must_use]
    pub const fn max_caller_authority_tier(&self) -> IpcCallerAuthorityTier {
        self.max_caller_authority_tier
    }

    /// Borrows the required daemon-owned presence confirmation surfaces.
    #[must_use]
    pub const fn required_presence_surfaces(&self) -> &BTreeSet<IpcPresenceConfirmationSurface> {
        &self.required_presence_surfaces
    }

    /// Returns the interactive presence confirmation TTL in milliseconds, when escalation is enabled.
    #[must_use]
    pub const fn presence_ttl_millis(&self) -> Option<u64> {
        self.presence_ttl_millis
    }

    /// Returns the bounded per-call process-boundary deadline in milliseconds.
    #[must_use]
    pub const fn request_deadline_millis(&self) -> u64 {
        self.request_deadline_millis
    }
}

impl IpcMemberDeclaration {
    /// Validates static `ipc-port` member side-effect flags, form sets, cross-slot relations, slot inheritance rules, and `XA-09` threat coverage.
    pub fn try_new(params: IpcMemberDeclarationConstructorParams) -> IpcMemberDeclarationReturn {
        if params.performs_irreversible_effect {
            return Err(IpcDeclarationError::IrreversibleEffectForbiddenOnIpc);
        }
        if !params.can_raise_runtime_refusal {
            return Err(IpcDeclarationError::RuntimeRefusalRequiredOnIpc);
        }
        if params.refusal_can_follow_own_effect {
            return Err(IpcDeclarationError::RefusalCannotFollowNonExistentEffect);
        }

        if params.accepted_frame_bounds.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::FrameBoundForm,
            });
        }
        for &bound in &params.accepted_frame_bounds {
            let _ = bound.validate()?;
        }

        if params.accepted_principal_forms.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::ControlPrincipalForm,
            });
        }
        let mut allows_escalation = false;
        for &principal_form in &params.accepted_principal_forms {
            let _ = principal_form.validate()?;
            if principal_form.max_authority_tier()
                == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
            {
                allows_escalation = true;
            }
        }
        if allows_escalation && params.accepted_presence_nonce_forms.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::PresenceNonceForm,
            });
        }
        if allows_escalation && params.accepted_presence_receipt_forms.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::PresenceReceiptForm,
            });
        }
        for &nonce_form in &params.accepted_presence_nonce_forms {
            let _ = nonce_form.validate()?;
        }
        for &receipt_form in &params.accepted_presence_receipt_forms {
            let _ = receipt_form.encoded_byte_length()?;
        }

        if params.emitted_outbound_frame_forms.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::FrameEnvelopeForm,
            });
        }
        for &frame_form in &params.emitted_outbound_frame_forms {
            let _ = frame_form.validate()?;
            if frame_form.direction() != IpcFrameDirection::Outbound {
                return Err(IpcDeclarationError::OutboundFrameFormMustBeOutbound);
            }
        }

        if params.supported_operations.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::IpcOperation,
            });
        }
        if params.required_cross_slot_relations.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::CrossSlotRelation,
            });
        }
        if params.output_inheritance_rules.is_empty() {
            return Err(IpcDeclarationError::EmptyDeclarationSet {
                domain: IpcDeclarationDomain::InheritedProperty,
            });
        }

        for relation in IpcCrossSlotRelation::ALL {
            if !params.required_cross_slot_relations.contains(&relation) {
                return Err(IpcDeclarationError::MissingRequiredCrossSlotRelation { relation });
            }
        }
        for &rule in &params.output_inheritance_rules {
            let target_is_output = matches!(
                rule.output_slot,
                IpcSlotIdentifier::OutboundFrame | IpcSlotIdentifier::PresenceReceipt
            );
            if !target_is_output
                || rule.source_slot == IpcSlotIdentifier::OutboundFrame
                || rule.output_slot == rule.source_slot
            {
                return Err(IpcDeclarationError::InvalidInheritanceRule {
                    output_slot: rule.output_slot,
                    source_slot: rule.source_slot,
                });
            }
        }
        for threat in IpcSupplyChainThreatKind::ALL {
            if !params.countered_threats.contains(&threat) {
                return Err(IpcDeclarationError::MissingCounteredThreat { threat });
            }
        }

        Ok(Self {
            member_id: params.member_id,
            accepted_frame_bounds: params.accepted_frame_bounds,
            accepted_principal_forms: params.accepted_principal_forms,
            accepted_presence_nonce_forms: params.accepted_presence_nonce_forms,
            accepted_presence_receipt_forms: params.accepted_presence_receipt_forms,
            emitted_outbound_frame_forms: params.emitted_outbound_frame_forms,
            supported_operations: params.supported_operations,
            required_cross_slot_relations: params.required_cross_slot_relations,
            output_inheritance_rules: params.output_inheritance_rules,
            countered_threats: params.countered_threats,
            performs_irreversible_effect: params.performs_irreversible_effect,
            can_raise_runtime_refusal: params.can_raise_runtime_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Returns this member's closed [`IpcIdentifier`].
    #[must_use]
    pub const fn member_id(&self) -> IpcIdentifier {
        self.member_id
    }

    /// Borrows the accepted pre-parse frame bound form descriptors.
    #[must_use]
    pub const fn accepted_frame_bounds(&self) -> &BTreeSet<IpcFrameBoundFormDescriptor> {
        &self.accepted_frame_bounds
    }

    /// Borrows the accepted control-principal form descriptors.
    #[must_use]
    pub const fn accepted_principal_forms(&self) -> &BTreeSet<IpcControlPrincipalFormDescriptor> {
        &self.accepted_principal_forms
    }

    /// Borrows the accepted single-use presence-nonce form descriptors.
    #[must_use]
    pub const fn accepted_presence_nonce_forms(&self) -> &BTreeSet<IpcPresenceNonceFormDescriptor> {
        &self.accepted_presence_nonce_forms
    }

    /// Borrows the accepted presence-receipt form descriptors.
    #[must_use]
    pub const fn accepted_presence_receipt_forms(
        &self,
    ) -> &BTreeSet<IpcPresenceReceiptFormDescriptor> {
        &self.accepted_presence_receipt_forms
    }

    /// Borrows the emitted outbound frame envelope form descriptors.
    #[must_use]
    pub const fn emitted_outbound_frame_forms(&self) -> &BTreeSet<IpcFrameEnvelopeFormDescriptor> {
        &self.emitted_outbound_frame_forms
    }

    /// Borrows the supported local IPC operations.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<IpcOperationIdentifier> {
        &self.supported_operations
    }

    /// Borrows the required cross-slot relations.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<IpcCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Borrows the declared slot-to-slot form inheritance rules.
    #[must_use]
    pub const fn output_inheritance_rules(&self) -> &BTreeSet<IpcSlotInheritanceRule> {
        &self.output_inheritance_rules
    }

    /// Borrows the countered `XA-09` supply-chain threat kinds.
    #[must_use]
    pub const fn countered_threats(&self) -> &BTreeSet<IpcSupplyChainThreatKind> {
        &self.countered_threats
    }

    /// Returns whether this member performs irreversible effects (always `false`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Returns whether this member can raise runtime refusals (always `true`).
    #[must_use]
    pub const fn can_raise_runtime_refusal(&self) -> bool {
        self.can_raise_runtime_refusal
    }

    /// Returns whether a runtime refusal can follow an own effect (always `false`).
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}
