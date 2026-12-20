//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] descriptors, endpoint labels, plan parameters, member declarations, and digest parameters.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapper};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

pub use super::mock_malformed::{
    CONTROL_PRINCIPAL_REGRESSION_FIXTURES, FRAME_ENVELOPE_REGRESSION_FIXTURES,
    PRESENCE_NONCE_REGRESSION_FIXTURES, PRESENCE_RECEIPT_REGRESSION_FIXTURES,
    arb_malformed_control_principal_metadata_bytes, arb_malformed_frame_envelope_bytes,
    arb_malformed_ipc_control_principal_product, arb_malformed_ipc_frame_envelope_product,
    arb_malformed_ipc_presence_receipt_product, arb_malformed_presence_nonce_bytes,
    arb_malformed_presence_receipt_bytes, arb_malformed_single_use_presence_nonce,
};
pub use super::mock_principal_and_frame::{
    IpcControlPrincipalConstructorParamsOverrides, IpcControlPrincipalMetadataViewOverrides,
    IpcControlPrincipalReceiptParamsOverrides, IpcControlPrincipalViewOverrides,
    IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeReceiptParamsOverrides,
    IpcFrameEnvelopeViewOverrides, RawIpcControlPrincipalMetadataDecodeParamsOverrides,
    RawIpcFrameEnvelopeDecodeParamsOverrides, build_ipc_control_principal_constructor_params,
    build_ipc_control_principal_metadata_view, build_ipc_control_principal_product,
    build_ipc_control_principal_receipt_params, build_ipc_control_principal_view,
    build_ipc_frame_envelope_constructor_params, build_ipc_frame_envelope_product,
    build_ipc_frame_envelope_receipt_params, build_ipc_frame_envelope_view,
    build_raw_ipc_control_principal_metadata_decode_params,
    build_raw_ipc_frame_envelope_decode_params,
};
pub use super::mock_products::{
    IpcPresenceReceiptConstructorParamsOverrides, IpcPresenceReceiptParamsOverrides,
    IpcPresenceReceiptViewOverrides, PresenceNonceReceiptParamsOverrides,
    PresenceNonceViewOverrides, RawIpcPresenceReceiptDecodeParamsOverrides,
    RawPresenceNonceDecodeParamsOverrides, SingleUsePresenceNonceCommitErrorOverrides,
    SingleUsePresenceNonceCommitOutcomeOverrides, SingleUsePresenceNonceConstructorParamsOverrides,
    build_ipc_presence_receipt_constructor_params, build_ipc_presence_receipt_params,
    build_ipc_presence_receipt_product, build_ipc_presence_receipt_view,
    build_presence_nonce_receipt_params, build_presence_nonce_view,
    build_raw_ipc_presence_receipt_decode_params, build_raw_presence_nonce_decode_params,
    build_single_use_presence_nonce, build_single_use_presence_nonce_commit_error,
    build_single_use_presence_nonce_commit_outcome,
    build_single_use_presence_nonce_constructor_params,
};
pub use super::mock_proptest::{
    arb_frame_bound_form_descriptor, arb_ipc_endpoint_label, arb_ipc_presence_receipt_product,
    arb_ipc_presence_receipt_product_for_form, arb_presence_nonce_form_descriptor,
    arb_presence_receipt_form_descriptor, arb_single_use_presence_nonce,
    arb_single_use_presence_nonce_for_form,
};
pub use super::mock_proptest_principal_and_frame::{
    arb_control_principal_form_descriptor, arb_frame_envelope_form_descriptor,
    arb_ipc_control_principal_product, arb_ipc_control_principal_product_for_form,
    arb_ipc_frame_envelope_product, arb_ipc_frame_envelope_product_for_form,
};

use super::interface::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcEndpointLabel, IpcEndpointLabelConstructorParams, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcFrameFingerprintParams, IpcIdentifier,
    IpcInheritedPropertyKind, IpcMemberDeclaration, IpcMemberDeclarationConstructorParams,
    IpcOperationIdentifier, IpcPlanParameters, IpcPlanParametersConstructorParams,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcProductKeyedDigestParams, IpcSlotIdentifier,
    IpcSlotInheritanceRule, IpcSupplyChainThreatKind, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_PRESENCE_NONCE_BYTES, PreParseFrameSizeCheckParams, PresenceNonceKeyedDigestParams,
};

pub(super) const DEFAULT_ENDPOINT_LABEL: &str = "chaintorrent.daemon.ipc-v1";
pub(super) const DEFAULT_MAX_INBOUND_FRAME_BYTES: u32 = 65_536;
pub(super) const DEFAULT_MAX_OUTBOUND_FRAME_BYTES: u32 = 65_536;
pub(super) const DEFAULT_MAX_INBOUND_QUEUE_DEPTH: u16 = 64;
pub(super) const DEFAULT_PRESENCE_TTL_MILLIS: u64 = 30_000;
pub(super) const DEFAULT_REQUEST_DEADLINE_MILLIS: u64 = 5_000;
pub(super) const DEFAULT_DIGEST_KEY: &[u8] = b"chaintorrent-ipc-declaration-test-key-01";
pub(super) const DEFAULT_DIGEST_CONTEXT: &[u8] = b"ipc-declaration-default-context";
pub(super) const DEFAULT_SECRET_DIGESTS: &[KeyedDigest] = &[];

pub(super) const fn default_frame_bound() -> IpcFrameBoundFormDescriptor {
    IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: DEFAULT_MAX_INBOUND_FRAME_BYTES,
        max_outbound_frame_bytes: DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
        max_inbound_queue_depth: DEFAULT_MAX_INBOUND_QUEUE_DEPTH,
    }
}

pub(super) const fn default_token_secret_form() -> SecretFormDescriptor {
    SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    }
}

pub(super) const fn default_presence_nonce_form() -> IpcPresenceNonceFormDescriptor {
    IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: DEFAULT_PRESENCE_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    }
}

pub(super) const fn default_presence_receipt_form() -> IpcPresenceReceiptFormDescriptor {
    IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    }
}

/// Optional field overrides for [`build_pre_parse_frame_size_check_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PreParseFrameSizeCheckParamsOverrides {
    /// Optional replacement frame direction.
    pub direction: Option<IpcFrameDirection>,
    /// Optional replacement declared wire frame byte count.
    pub declared_frame_bytes: Option<u32>,
}

/// Builds valid [`PreParseFrameSizeCheckParams`].
#[must_use]
pub fn build_pre_parse_frame_size_check_params(
    overrides: PreParseFrameSizeCheckParamsOverrides,
) -> PreParseFrameSizeCheckParams {
    PreParseFrameSizeCheckParams {
        direction: overrides.direction.unwrap_or(IpcFrameDirection::Inbound),
        declared_frame_bytes: overrides.declared_frame_bytes.unwrap_or(256),
    }
}

/// Optional field overrides for [`build_ipc_endpoint_label_constructor_params`] and [`build_ipc_endpoint_label`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcEndpointLabelConstructorParamsOverrides {
    /// Optional replacement logical endpoint label string.
    pub label: Option<String>,
}

/// Builds valid [`IpcEndpointLabelConstructorParams`].
#[must_use]
pub fn build_ipc_endpoint_label_constructor_params(
    overrides: IpcEndpointLabelConstructorParamsOverrides,
) -> IpcEndpointLabelConstructorParams {
    IpcEndpointLabelConstructorParams {
        label: overrides
            .label
            .unwrap_or_else(|| DEFAULT_ENDPOINT_LABEL.to_owned()),
    }
}

/// Builds a validated [`IpcEndpointLabel`] via [`IpcEndpointLabel::try_new`].
#[must_use]
pub fn build_ipc_endpoint_label(
    overrides: IpcEndpointLabelConstructorParamsOverrides,
) -> IpcEndpointLabel {
    IpcEndpointLabel::try_new(build_ipc_endpoint_label_constructor_params(overrides))
        .expect("built IpcEndpointLabelConstructorParams satisfy IpcEndpointLabel invariants")
}

/// Optional field overrides for [`build_ipc_slot_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcSlotInheritanceRuleOverrides {
    /// Optional replacement output slot.
    pub output_slot: Option<IpcSlotIdentifier>,
    /// Optional replacement source slot.
    pub source_slot: Option<IpcSlotIdentifier>,
    /// Optional replacement inherited property kind.
    pub inherited_property: Option<IpcInheritedPropertyKind>,
}

/// Builds a valid [`IpcSlotInheritanceRule`].
#[must_use]
pub fn build_ipc_slot_inheritance_rule(
    overrides: IpcSlotInheritanceRuleOverrides,
) -> IpcSlotInheritanceRule {
    IpcSlotInheritanceRule {
        output_slot: overrides
            .output_slot
            .unwrap_or(IpcSlotIdentifier::OutboundFrame),
        source_slot: overrides
            .source_slot
            .unwrap_or(IpcSlotIdentifier::InboundFrame),
        inherited_property: overrides
            .inherited_property
            .unwrap_or(IpcInheritedPropertyKind::CorrelationIdentity),
    }
}

/// Optional field overrides for [`build_ipc_plan_parameters_constructor_params`] and [`build_ipc_plan_parameters`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcPlanParametersConstructorParamsOverrides {
    /// Optional replacement validated endpoint label.
    pub endpoint_label: Option<IpcEndpointLabel>,
    /// Optional replacement pre-parse frame bound descriptor.
    pub frame_bound: Option<IpcFrameBoundFormDescriptor>,
    /// Optional replacement allowed operation set.
    pub allowed_operations: Option<BTreeSet<IpcOperationIdentifier>>,
    /// Optional replacement maximum caller authority tier.
    pub max_caller_authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement required presence confirmation surfaces.
    pub required_presence_surfaces: Option<BTreeSet<IpcPresenceConfirmationSurface>>,
    /// Optional replacement `Option<u64>` presence TTL override.
    pub presence_ttl_millis: Option<Option<u64>>,
    /// Optional replacement per-call deadline in milliseconds.
    pub request_deadline_millis: Option<u64>,
}

/// Builds valid [`IpcPlanParametersConstructorParams`].
#[must_use]
pub fn build_ipc_plan_parameters_constructor_params(
    overrides: IpcPlanParametersConstructorParamsOverrides,
) -> IpcPlanParametersConstructorParams {
    let tier = overrides
        .max_caller_authority_tier
        .unwrap_or(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence);
    let default_surfaces = if tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence {
        BTreeSet::from([IpcPresenceConfirmationSurface::DaemonDesktopDialog])
    } else {
        BTreeSet::new()
    };
    let default_ttl = if tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence {
        Some(DEFAULT_PRESENCE_TTL_MILLIS)
    } else {
        None
    };
    let default_ops = match tier {
        IpcCallerAuthorityTier::AnyLocalCaller => {
            BTreeSet::from([IpcOperationIdentifier::PackageResolve])
        }
        IpcCallerAuthorityTier::ControlPrincipal => BTreeSet::from([
            IpcOperationIdentifier::PackageResolve,
            IpcOperationIdentifier::StatusHealth,
            IpcOperationIdentifier::JobRepair,
        ]),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => BTreeSet::from([
            IpcOperationIdentifier::PackageResolve,
            IpcOperationIdentifier::StatusHealth,
            IpcOperationIdentifier::IdentityCreate,
        ]),
    };
    IpcPlanParametersConstructorParams {
        endpoint_label: overrides
            .endpoint_label
            .unwrap_or_else(|| build_ipc_endpoint_label(Default::default())),
        frame_bound: overrides.frame_bound.unwrap_or_else(default_frame_bound),
        allowed_operations: overrides.allowed_operations.unwrap_or(default_ops),
        max_caller_authority_tier: tier,
        required_presence_surfaces: overrides
            .required_presence_surfaces
            .unwrap_or(default_surfaces),
        presence_ttl_millis: overrides.presence_ttl_millis.unwrap_or(default_ttl),
        request_deadline_millis: overrides
            .request_deadline_millis
            .unwrap_or(DEFAULT_REQUEST_DEADLINE_MILLIS),
    }
}

/// Builds a validated [`IpcPlanParameters`] via [`IpcPlanParameters::try_new`].
#[must_use]
pub fn build_ipc_plan_parameters(
    overrides: IpcPlanParametersConstructorParamsOverrides,
) -> IpcPlanParameters {
    IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(overrides))
        .expect("built IpcPlanParametersConstructorParams satisfy IpcPlanParameters invariants")
}

/// Optional field overrides for [`build_ipc_member_declaration_constructor_params`] and [`build_ipc_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement member identifier.
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement accepted frame bounds.
    pub accepted_frame_bounds: Option<BTreeSet<IpcFrameBoundFormDescriptor>>,
    /// Optional replacement accepted principal forms.
    pub accepted_principal_forms: Option<BTreeSet<IpcControlPrincipalFormDescriptor>>,
    /// Optional replacement accepted presence nonce forms.
    pub accepted_presence_nonce_forms: Option<BTreeSet<IpcPresenceNonceFormDescriptor>>,
    /// Optional replacement accepted presence receipt forms.
    pub accepted_presence_receipt_forms: Option<BTreeSet<IpcPresenceReceiptFormDescriptor>>,
    /// Optional replacement emitted outbound frame forms.
    pub emitted_outbound_frame_forms: Option<BTreeSet<IpcFrameEnvelopeFormDescriptor>>,
    /// Optional replacement supported operations.
    pub supported_operations: Option<BTreeSet<IpcOperationIdentifier>>,
    /// Optional replacement required cross-slot relations.
    pub required_cross_slot_relations: Option<BTreeSet<IpcCrossSlotRelation>>,
    /// Optional replacement output slot inheritance rules.
    pub output_inheritance_rules: Option<BTreeSet<IpcSlotInheritanceRule>>,
    /// Optional replacement countered supply-chain threats.
    pub countered_threats: Option<BTreeSet<IpcSupplyChainThreatKind>>,
    /// Optional replacement `performs_irreversible_effect` flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement `can_raise_runtime_refusal` flag.
    pub can_raise_runtime_refusal: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect` flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`IpcMemberDeclarationConstructorParams`].
#[must_use]
pub fn build_ipc_member_declaration_constructor_params(
    overrides: IpcMemberDeclarationConstructorParamsOverrides,
) -> IpcMemberDeclarationConstructorParams {
    let frame_bound = default_frame_bound();
    IpcMemberDeclarationConstructorParams {
        member_id: overrides.member_id.unwrap_or(IpcIdentifier::UnixSocket),
        accepted_frame_bounds: overrides
            .accepted_frame_bounds
            .unwrap_or_else(|| BTreeSet::from([frame_bound])),
        accepted_principal_forms: overrides.accepted_principal_forms.unwrap_or_else(|| {
            BTreeSet::from([
                IpcControlPrincipalFormDescriptor::PackageCallerOnly,
                IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    allows_local_presence_escalation: true,
                },
                IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    token_secret_form: default_token_secret_form(),
                    allows_local_presence_escalation: true,
                },
            ])
        }),
        accepted_presence_nonce_forms: overrides
            .accepted_presence_nonce_forms
            .unwrap_or_else(|| BTreeSet::from([default_presence_nonce_form()])),
        accepted_presence_receipt_forms: overrides
            .accepted_presence_receipt_forms
            .unwrap_or_else(|| BTreeSet::from([default_presence_receipt_form()])),
        emitted_outbound_frame_forms: overrides.emitted_outbound_frame_forms.unwrap_or_else(|| {
            BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
            ])
        }),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| BTreeSet::from(IpcOperationIdentifier::ALL)),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or_else(|| BTreeSet::from(IpcCrossSlotRelation::ALL)),
        output_inheritance_rules: overrides.output_inheritance_rules.unwrap_or_else(|| {
            BTreeSet::from([
                build_ipc_slot_inheritance_rule(Default::default()),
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
        performs_irreversible_effect: overrides.performs_irreversible_effect.unwrap_or(false),
        can_raise_runtime_refusal: overrides.can_raise_runtime_refusal.unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
    }
}

/// Builds a validated [`IpcMemberDeclaration`] via [`IpcMemberDeclaration::try_new`].
#[must_use]
pub fn build_ipc_member_declaration(
    overrides: IpcMemberDeclarationConstructorParamsOverrides,
) -> IpcMemberDeclaration {
    IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(overrides))
        .expect(
            "built IpcMemberDeclarationConstructorParams satisfy IpcMemberDeclaration invariants",
        )
}

/// Optional field overrides for [`build_ipc_product_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcProductKeyedDigestParamsOverrides<'a> {
    /// Optional replacement `KMAC256` PRF key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement public caller transcript context slice.
    pub context: Option<&'a [u8]>,
}

/// Builds valid [`IpcProductKeyedDigestParams`] over a caller-handed [`SecretWrapper`] borrow.
#[must_use]
pub fn build_ipc_product_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    overrides: IpcProductKeyedDigestParamsOverrides<'a>,
) -> IpcProductKeyedDigestParams<'a> {
    IpcProductKeyedDigestParams {
        secret,
        digest_key: overrides.digest_key.unwrap_or(DEFAULT_DIGEST_KEY),
        context: overrides.context.unwrap_or(DEFAULT_DIGEST_CONTEXT),
    }
}

/// Optional field overrides for [`build_presence_nonce_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PresenceNonceKeyedDigestParamsOverrides<'a> {
    /// Optional replacement `KMAC256` PRF key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement public caller transcript context slice.
    pub context: Option<&'a [u8]>,
}

/// Builds valid [`PresenceNonceKeyedDigestParams`].
#[must_use]
pub fn build_presence_nonce_keyed_digest_params<'a>(
    overrides: PresenceNonceKeyedDigestParamsOverrides<'a>,
) -> PresenceNonceKeyedDigestParams<'a> {
    PresenceNonceKeyedDigestParams {
        digest_key: overrides.digest_key.unwrap_or(DEFAULT_DIGEST_KEY),
        context: overrides.context.unwrap_or(DEFAULT_DIGEST_CONTEXT),
    }
}

/// Optional field overrides for [`build_ipc_frame_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcFrameFingerprintParamsOverrides<'a> {
    /// Optional replacement `KMAC256` PRF key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement pre-computed secret [`KeyedDigest`] slice.
    pub secret_digests: Option<&'a [KeyedDigest]>,
}

/// Builds valid [`IpcFrameFingerprintParams`].
#[must_use]
pub fn build_ipc_frame_fingerprint_params<'a>(
    overrides: IpcFrameFingerprintParamsOverrides<'a>,
) -> IpcFrameFingerprintParams<'a> {
    IpcFrameFingerprintParams {
        digest_key: overrides.digest_key.unwrap_or(DEFAULT_DIGEST_KEY),
        secret_digests: overrides.secret_digests.unwrap_or(DEFAULT_SECRET_DIGESTS),
    }
}
