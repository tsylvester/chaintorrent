//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed standalone function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcInheritedPropertyKind, IpcMemberDeclaration, IpcMemberDeclarationConstructorParamsOverrides,
    IpcOperationIdentifier, IpcPlanParameters, IpcPlanParametersConstructorParamsOverrides,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier, IpcSlotInheritanceRule,
    IpcSlotInheritanceRuleOverrides, IpcSupplyChainThreatKind, MIN_PRESENCE_NONCE_BYTES,
    build_ipc_member_declaration, build_ipc_plan_parameters, build_ipc_slot_inheritance_rule,
};

use super::interface::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, IpcAcceptanceReturn,
    IpcAcceptedForms,
};

const DEFAULT_MAX_INBOUND_FRAME_BYTES: u32 = 65_536;
const DEFAULT_MAX_OUTBOUND_FRAME_BYTES: u32 = 65_536;
const DEFAULT_MAX_INBOUND_QUEUE_DEPTH: u16 = 64;
const DEFAULT_PRESENCE_TTL_MILLIS: u64 = 30_000;
const DEFAULT_PRESENCE_NONCE_ENCODED_BYTES: usize = 105;

const fn default_frame_bound() -> IpcFrameBoundFormDescriptor {
    IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: DEFAULT_MAX_INBOUND_FRAME_BYTES,
        max_outbound_frame_bytes: DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
        max_inbound_queue_depth: DEFAULT_MAX_INBOUND_QUEUE_DEPTH,
    }
}

const fn default_inbound_frame_form() -> IpcFrameEnvelopeFormDescriptor {
    IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: default_frame_bound(),
        authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        requires_idempotency_key: true,
    }
}

const fn default_outbound_frame_form() -> IpcFrameEnvelopeFormDescriptor {
    IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: default_frame_bound(),
        authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        requires_idempotency_key: true,
    }
}

const fn default_caller_principal_form() -> IpcControlPrincipalFormDescriptor {
    IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allows_local_presence_escalation: true,
    }
}

const fn default_presence_nonce_form() -> IpcPresenceNonceFormDescriptor {
    IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: DEFAULT_PRESENCE_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    }
}

const fn default_presence_receipt_form() -> IpcPresenceReceiptFormDescriptor {
    IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    }
}

const fn default_presence_nonce_single_use_form() -> SingleUseFormDescriptor {
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: DEFAULT_PRESENCE_NONCE_ENCODED_BYTES,
    }
}

/// Optional field overrides for [`build_ipc_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`IpcAcceptanceDeps`] collaborator handle.
#[must_use]
pub fn build_ipc_acceptance_deps(_overrides: IpcAcceptanceDepsOverrides) -> IpcAcceptanceDeps {
    IpcAcceptanceDeps
}

/// Optional field overrides for [`build_ipc_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcAcceptanceParamsOverrides {
    /// Optional replacement selected `ipc-port` member identifier.
    pub selected_member: Option<IpcIdentifier>,
    /// Optional replacement validated [`IpcMemberDeclaration`].
    pub declaration: Option<IpcMemberDeclaration>,
    /// Optional replacement validated [`IpcPlanParameters`].
    pub plan_params: Option<IpcPlanParameters>,
}

/// Builds valid [`IpcAcceptanceParams`] whose defaults align with [`build_ipc_acceptance_payload`].
#[must_use]
pub fn build_ipc_acceptance_params(overrides: IpcAcceptanceParamsOverrides) -> IpcAcceptanceParams {
    IpcAcceptanceParams {
        selected_member: overrides
            .selected_member
            .unwrap_or(IpcIdentifier::UnixSocket),
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides::default())
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ipc_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcAcceptancePayloadOverrides {
    /// Optional replacement inbound frame envelope form descriptor.
    pub inbound_frame_form: Option<IpcFrameEnvelopeFormDescriptor>,
    /// Optional replacement caller control-principal form descriptor.
    pub caller_principal_form: Option<IpcControlPrincipalFormDescriptor>,
    /// Optional replacement `Option<IpcPresenceNonceFormDescriptor>` override.
    pub presence_nonce_form: Option<Option<IpcPresenceNonceFormDescriptor>>,
    /// Optional replacement `Option<IpcPresenceReceiptFormDescriptor>` override.
    pub presence_receipt_form: Option<Option<IpcPresenceReceiptFormDescriptor>>,
}

/// Builds a valid [`IpcAcceptancePayload`] whose defaults align with [`build_ipc_acceptance_params`].
#[must_use]
pub fn build_ipc_acceptance_payload(
    overrides: IpcAcceptancePayloadOverrides,
) -> IpcAcceptancePayload {
    IpcAcceptancePayload {
        inbound_frame_form: overrides
            .inbound_frame_form
            .unwrap_or_else(default_inbound_frame_form),
        caller_principal_form: overrides
            .caller_principal_form
            .unwrap_or_else(default_caller_principal_form),
        presence_nonce_form: overrides
            .presence_nonce_form
            .unwrap_or_else(|| Some(default_presence_nonce_form())),
        presence_receipt_form: overrides
            .presence_receipt_form
            .unwrap_or_else(|| Some(default_presence_receipt_form())),
    }
}

/// Optional field overrides for [`build_ipc_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcAcceptedFormsOverrides {
    /// Optional replacement selected `ipc-port` member identifier.
    pub selected_member: Option<IpcIdentifier>,
    /// Optional replacement admitted pre-parse frame bound descriptor.
    pub accepted_frame_bound: Option<IpcFrameBoundFormDescriptor>,
    /// Optional replacement admitted inbound frame form descriptor.
    pub accepted_inbound_frame_form: Option<IpcFrameEnvelopeFormDescriptor>,
    /// Optional replacement admitted caller principal form descriptor.
    pub accepted_caller_principal_form: Option<IpcControlPrincipalFormDescriptor>,
    /// Optional replacement `Option<PrincipalIdFormDescriptor>` override.
    pub accepted_principal_id_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement `Option<SecretFormDescriptor>` override.
    pub accepted_token_secret_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `Option<IpcPresenceNonceFormDescriptor>` override.
    pub accepted_presence_nonce_form: Option<Option<IpcPresenceNonceFormDescriptor>>,
    /// Optional replacement `Option<SingleUseFormDescriptor>` override.
    pub accepted_presence_nonce_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `Option<IpcPresenceReceiptFormDescriptor>` override.
    pub accepted_presence_receipt_form: Option<Option<IpcPresenceReceiptFormDescriptor>>,
    /// Optional replacement `Option<IpcPresenceConfirmationSurface>` override.
    pub accepted_presence_surface: Option<Option<IpcPresenceConfirmationSurface>>,
    /// Optional replacement uniquely resolved outbound frame form descriptor.
    pub emitted_outbound_frame_form: Option<IpcFrameEnvelopeFormDescriptor>,
    /// Optional replacement admitted operation set.
    pub admitted_operations: Option<BTreeSet<IpcOperationIdentifier>>,
    /// Optional replacement correlation identifier byte length.
    pub required_correlation_id_byte_length: Option<usize>,
    /// Optional replacement admitted idempotency scope set.
    pub admitted_idempotency_scopes: Option<BTreeSet<IdempotencyScopeKind>>,
    /// Optional replacement verified cross-slot relation set.
    pub verified_cross_slot_relations: Option<BTreeSet<IpcCrossSlotRelation>>,
    /// Optional replacement verified inheritance rule set.
    pub verified_inheritance_rules: Option<BTreeSet<IpcSlotInheritanceRule>>,
    /// Optional replacement countered supply-chain threat set.
    pub countered_threats: Option<BTreeSet<IpcSupplyChainThreatKind>>,
}

/// Builds valid [`IpcAcceptedForms`] matching the defaults of [`build_ipc_acceptance_params`] and [`build_ipc_acceptance_payload`].
#[must_use]
pub fn build_ipc_accepted_forms(overrides: IpcAcceptedFormsOverrides) -> IpcAcceptedForms {
    IpcAcceptedForms {
        selected_member: overrides
            .selected_member
            .unwrap_or(IpcIdentifier::UnixSocket),
        accepted_frame_bound: overrides
            .accepted_frame_bound
            .unwrap_or_else(default_frame_bound),
        accepted_inbound_frame_form: overrides
            .accepted_inbound_frame_form
            .unwrap_or_else(default_inbound_frame_form),
        accepted_caller_principal_form: overrides
            .accepted_caller_principal_form
            .unwrap_or_else(default_caller_principal_form),
        accepted_principal_id_form: overrides
            .accepted_principal_id_form
            .unwrap_or(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        accepted_token_secret_form: overrides.accepted_token_secret_form.unwrap_or(None),
        accepted_presence_nonce_form: overrides
            .accepted_presence_nonce_form
            .unwrap_or_else(|| Some(default_presence_nonce_form())),
        accepted_presence_nonce_single_use_form: overrides
            .accepted_presence_nonce_single_use_form
            .unwrap_or_else(|| Some(default_presence_nonce_single_use_form())),
        accepted_presence_receipt_form: overrides
            .accepted_presence_receipt_form
            .unwrap_or_else(|| Some(default_presence_receipt_form())),
        accepted_presence_surface: overrides
            .accepted_presence_surface
            .unwrap_or(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        emitted_outbound_frame_form: overrides
            .emitted_outbound_frame_form
            .unwrap_or_else(default_outbound_frame_form),
        admitted_operations: overrides
            .admitted_operations
            .unwrap_or_else(|| BTreeSet::from([IpcOperationIdentifier::IdentityCreate])),
        required_correlation_id_byte_length: overrides
            .required_correlation_id_byte_length
            .unwrap_or(CORRELATION_ID_BYTE_LENGTH),
        admitted_idempotency_scopes: overrides
            .admitted_idempotency_scopes
            .unwrap_or_else(|| BTreeSet::from(IdempotencyScopeKind::ALL)),
        verified_cross_slot_relations: overrides
            .verified_cross_slot_relations
            .unwrap_or_else(|| BTreeSet::from(IpcCrossSlotRelation::ALL)),
        verified_inheritance_rules: overrides.verified_inheritance_rules.unwrap_or_else(|| {
            BTreeSet::from([
                build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides::default()),
                build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
                    output_slot: Some(IpcSlotIdentifier::PresenceReceipt),
                    source_slot: Some(IpcSlotIdentifier::CallerPrincipal),
                    inherited_property: Some(IpcInheritedPropertyKind::PrincipalIdentityForm),
                }),
            ])
        }),
        countered_threats: overrides
            .countered_threats
            .unwrap_or_else(|| BTreeSet::from(IpcSupplyChainThreatKind::ALL)),
    }
}

/// Production-typed standalone function mock implementing [`super::AcceptIpcFormsFn`] with zero extra parameters or configuration state.
pub fn mock_accept_ipc_forms(
    _deps: &IpcAcceptanceDeps,
    _params: IpcAcceptanceParams,
    _payload: IpcAcceptancePayload,
) -> IpcAcceptanceReturn {
    Ok(build_ipc_accepted_forms(
        IpcAcceptedFormsOverrides::default(),
    ))
}
