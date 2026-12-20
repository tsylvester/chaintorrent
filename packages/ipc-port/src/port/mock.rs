//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] authority bindings, port parameters, move-only inputs and payloads, and presence-confirmation outputs.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprint, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeViewOverrides, IpcFrameFingerprintParamsOverrides,
    IpcOperationIdentifier, IpcPlanParameters, IpcPlanParametersConstructorParamsOverrides,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptConstructorParamsOverrides, IpcPresenceReceiptFormDescriptor,
    IpcPresenceReceiptProduct, MIN_PRESENCE_NONCE_BYTES, PresenceNonceViewOverrides,
    SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParamsOverrides,
    build_ipc_control_principal_product, build_ipc_frame_envelope_product,
    build_ipc_frame_envelope_view, build_ipc_frame_fingerprint_params, build_ipc_plan_parameters,
    build_ipc_presence_receipt_product, build_presence_nonce_view, build_single_use_presence_nonce,
};

use super::interface::{
    IpcConfirmedPresenceOutput, IpcControlPrincipalBinding, IpcInput, IpcOutput,
    IpcPortAuthorityBinding, IpcPortParams, IpcPortPayload, IpcPresenceConfirmationOutcome,
    IpcPresenceEscalationBinding,
};

const DEFAULT_MAX_INBOUND_FRAME_BYTES: u32 = 65_536;
const DEFAULT_MAX_OUTBOUND_FRAME_BYTES: u32 = 65_536;
const DEFAULT_MAX_INBOUND_QUEUE_DEPTH: u16 = 64;
const DEFAULT_PRESENCE_TTL_MILLIS: u64 = 30_000;
const DEFAULT_CORRELATION_ID_BYTE: u8 = 0x31;
const DEFAULT_OBSERVED_OFFSET_MILLIS: u64 = 5_000;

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

fn inferred_token_secret_form(
    accepted_principal_forms: &BTreeSet<IpcControlPrincipalFormDescriptor>,
) -> Option<SecretFormDescriptor> {
    accepted_principal_forms.iter().find_map(|form| match form {
        IpcControlPrincipalFormDescriptor::PackageCallerOnly
        | IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { .. } => None,
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            token_secret_form, ..
        } => Some(*token_secret_form),
    })
}

fn build_key_aligned_input(idempotency_key: StageIdempotencyKey) -> IpcInput {
    let correlation_id = *idempotency_key.correlation_id();
    let inbound_frame =
        build_ipc_frame_envelope_product(IpcFrameEnvelopeConstructorParamsOverrides {
            form_descriptor: Some(default_inbound_frame_form()),
            view: Some(build_ipc_frame_envelope_view(
                IpcFrameEnvelopeViewOverrides {
                    direction: Some(IpcFrameDirection::Inbound),
                    operation: Some(IpcOperationIdentifier::IdentityCreate),
                    correlation_id: Some(correlation_id),
                    idempotency_key: Some(Some(idempotency_key)),
                    payload_body: None,
                },
            )),
        });
    let issued_at = idempotency_key.issued_at_unix_millis();
    let nonce_timestamps = issued_at
        .checked_add(DEFAULT_PRESENCE_TTL_MILLIS)
        .map(|expires_at| (issued_at, expires_at));
    let presence_nonce =
        build_single_use_presence_nonce(SingleUsePresenceNonceConstructorParamsOverrides {
            form_descriptor: Some(default_presence_nonce_form()),
            view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                operation: Some(IpcOperationIdentifier::IdentityCreate),
                correlation_id: Some(correlation_id),
                issued_at_unix_millis: nonce_timestamps.map(|(issued, _)| issued),
                expires_at_unix_millis: nonce_timestamps.map(|(_, expires)| expires),
                ..PresenceNonceViewOverrides::default()
            })),
        });
    build_ipc_input(IpcInputOverrides {
        inbound_frame: Some(inbound_frame),
        caller_principal: None,
        presence_nonce: Some(Some(presence_nonce)),
    })
}

/// Optional field overrides for [`build_ipc_control_principal_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcControlPrincipalBindingOverrides {
    /// Optional replacement installing control [`PrincipalId`].
    pub installing_principal: Option<PrincipalId>,
    /// Optional replacement admitted [`IpcControlPrincipalFormDescriptor`] set.
    pub accepted_principal_forms: Option<BTreeSet<IpcControlPrincipalFormDescriptor>>,
    /// Optional replacement `Option<SecretFormDescriptor>` override.
    pub expected_token_secret_form: Option<Option<SecretFormDescriptor>>,
}

/// Builds a valid [`IpcControlPrincipalBinding`] defaulting to an `EvmBytes20` installing principal with peer-credential escalation and `expected_token_secret_form: None`.
#[must_use]
pub fn build_ipc_control_principal_binding(
    overrides: IpcControlPrincipalBindingOverrides,
) -> IpcControlPrincipalBinding {
    let accepted_principal_forms = overrides
        .accepted_principal_forms
        .unwrap_or_else(|| BTreeSet::from([default_caller_principal_form()]));
    let expected_token_secret_form = overrides
        .expected_token_secret_form
        .unwrap_or_else(|| inferred_token_secret_form(&accepted_principal_forms));
    IpcControlPrincipalBinding {
        installing_principal: overrides.installing_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        accepted_principal_forms,
        expected_token_secret_form,
    }
}

/// Optional field overrides for [`build_ipc_presence_escalation_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPresenceEscalationBindingOverrides {
    /// Optional replacement [`IpcControlPrincipalBinding`].
    pub control_binding: Option<IpcControlPrincipalBinding>,
    /// Optional replacement admitted [`IpcPresenceNonceFormDescriptor`] set.
    pub accepted_presence_nonce_forms: Option<BTreeSet<IpcPresenceNonceFormDescriptor>>,
    /// Optional replacement emitted [`IpcPresenceReceiptFormDescriptor`] set.
    pub emitted_presence_receipt_forms: Option<BTreeSet<IpcPresenceReceiptFormDescriptor>>,
}

/// Builds a valid [`IpcPresenceEscalationBinding`] pairing [`build_ipc_control_principal_binding`] with `DaemonDesktopDialog` presence nonce and receipt forms.
#[must_use]
pub fn build_ipc_presence_escalation_binding(
    overrides: IpcPresenceEscalationBindingOverrides,
) -> IpcPresenceEscalationBinding {
    IpcPresenceEscalationBinding {
        control_binding: overrides.control_binding.unwrap_or_else(|| {
            build_ipc_control_principal_binding(IpcControlPrincipalBindingOverrides::default())
        }),
        accepted_presence_nonce_forms: overrides
            .accepted_presence_nonce_forms
            .unwrap_or_else(|| BTreeSet::from([default_presence_nonce_form()])),
        emitted_presence_receipt_forms: overrides
            .emitted_presence_receipt_forms
            .unwrap_or_else(|| BTreeSet::from([default_presence_receipt_form()])),
    }
}

/// Optional field overrides for [`build_ipc_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPortParamsOverrides {
    /// Optional replacement validated [`IpcPlanParameters`].
    pub plan_params: Option<IpcPlanParameters>,
    /// Optional replacement closed [`IpcPortAuthorityBinding`].
    pub authority_binding: Option<IpcPortAuthorityBinding>,
    /// Optional replacement admitted inbound [`IpcFrameEnvelopeFormDescriptor`] set.
    pub accepted_inbound_frame_forms: Option<BTreeSet<IpcFrameEnvelopeFormDescriptor>>,
    /// Optional replacement emitted outbound [`IpcFrameEnvelopeFormDescriptor`] set.
    pub emitted_outbound_frame_forms: Option<BTreeSet<IpcFrameEnvelopeFormDescriptor>>,
}

/// Builds valid [`IpcPortParams`] aligned across `plan_params`, `ControlPrincipalWithPresence` authority binding, and inbound/outbound frame forms.
#[must_use]
pub fn build_ipc_port_params(overrides: IpcPortParamsOverrides) -> IpcPortParams {
    IpcPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides::default())
        }),
        authority_binding: overrides.authority_binding.unwrap_or_else(|| {
            IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                build_ipc_presence_escalation_binding(
                    IpcPresenceEscalationBindingOverrides::default(),
                ),
            )
        }),
        accepted_inbound_frame_forms: overrides
            .accepted_inbound_frame_forms
            .unwrap_or_else(|| BTreeSet::from([default_inbound_frame_form()])),
        emitted_outbound_frame_forms: overrides
            .emitted_outbound_frame_forms
            .unwrap_or_else(|| BTreeSet::from([default_outbound_frame_form()])),
    }
}

/// Optional field overrides for [`build_ipc_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcInputOverrides {
    /// Optional replacement inbound [`IpcFrameEnvelopeProduct`].
    pub inbound_frame: Option<IpcFrameEnvelopeProduct>,
    /// Optional replacement move-only [`IpcControlPrincipalProduct`].
    pub caller_principal: Option<IpcControlPrincipalProduct>,
    /// Optional replacement `Option<SingleUsePresenceNonce>` override.
    pub presence_nonce: Option<Option<SingleUsePresenceNonce>>,
}

/// Builds a valid move-only [`IpcInput`] aligned with [`build_ipc_port_params`] defaults (`IdentityCreate`, `EvmBytes20` peer credentials, and `DaemonDesktopDialog` pending nonce).
#[must_use]
pub fn build_ipc_input(overrides: IpcInputOverrides) -> IpcInput {
    IpcInput {
        inbound_frame: overrides.inbound_frame.unwrap_or_else(|| {
            build_ipc_frame_envelope_product(IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(default_inbound_frame_form()),
                view: None,
            })
        }),
        caller_principal: overrides.caller_principal.unwrap_or_else(|| {
            build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides::default(),
            )
        }),
        presence_nonce: overrides.presence_nonce.unwrap_or_else(|| {
            Some(build_single_use_presence_nonce(
                SingleUsePresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_ipc_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcPortPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `64`-byte [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement caller-supplied Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement move-only [`IpcInput`].
    pub input: Option<IpcInput>,
}

/// Builds a valid move-only [`IpcPortPayload`] aligning `idempotency_key`, `input`, `input_fingerprint`, and deterministic `observed_at_unix_millis` within nonce TTL.
#[must_use]
pub fn build_ipc_port_payload(overrides: IpcPortPayloadOverrides) -> IpcPortPayload {
    let custom_key = overrides.idempotency_key;
    let idempotency_key = custom_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        })
    });
    let input = overrides.input.unwrap_or_else(|| {
        if custom_key.is_some() {
            build_key_aligned_input(idempotency_key)
        } else {
            build_ipc_input(IpcInputOverrides::default())
        }
    });
    let input_fingerprint = overrides.input_fingerprint.unwrap_or_else(|| {
        input
            .inbound_frame
            .input_fingerprint(build_ipc_frame_fingerprint_params(
                IpcFrameFingerprintParamsOverrides::default(),
            ))
            .expect("built IpcFrameEnvelopeProduct satisfies InputFingerprint invariants")
    });
    let observed_at_unix_millis = overrides.observed_at_unix_millis.unwrap_or_else(|| {
        idempotency_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_OBSERVED_OFFSET_MILLIS)
    });
    IpcPortPayload {
        idempotency_key,
        input_fingerprint,
        observed_at_unix_millis,
        input,
    }
}

/// Optional field overrides for [`build_ipc_confirmed_presence_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcConfirmedPresenceOutputOverrides {
    /// Optional replacement [`IpcPresenceReceiptProduct`].
    pub presence_receipt: Option<IpcPresenceReceiptProduct>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid [`IpcConfirmedPresenceOutput`] pairing a `consent_trace_recorded == true` presence receipt with an `OutputEmission` commit receipt.
#[must_use]
pub fn build_ipc_confirmed_presence_output(
    overrides: IpcConfirmedPresenceOutputOverrides,
) -> IpcConfirmedPresenceOutput {
    let single_use_form = default_presence_nonce_form()
        .single_use_form_descriptor()
        .expect("default presence nonce form descriptor maps to a valid SingleUseFormDescriptor");
    IpcConfirmedPresenceOutput {
        presence_receipt: overrides.presence_receipt.unwrap_or_else(|| {
            build_ipc_presence_receipt_product(
                IpcPresenceReceiptConstructorParamsOverrides::default(),
            )
        }),
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(single_use_form),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional field overrides for [`build_ipc_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcOutputOverrides {
    /// Optional replacement outbound [`IpcFrameEnvelopeProduct`].
    pub outbound_frame: Option<IpcFrameEnvelopeProduct>,
    /// Optional replacement closed [`IpcPresenceConfirmationOutcome`].
    pub presence_outcome: Option<IpcPresenceConfirmationOutcome>,
}

/// Builds a valid [`IpcOutput`] pairing an `Outbound` `IdentityCreate` frame with [`IpcPresenceConfirmationOutcome::Confirmed`].
#[must_use]
pub fn build_ipc_output(overrides: IpcOutputOverrides) -> IpcOutput {
    IpcOutput {
        outbound_frame: overrides.outbound_frame.unwrap_or_else(|| {
            build_ipc_frame_envelope_product(IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(default_outbound_frame_form()),
                view: None,
            })
        }),
        presence_outcome: overrides.presence_outcome.unwrap_or_else(|| {
            IpcPresenceConfirmationOutcome::Confirmed(build_ipc_confirmed_presence_output(
                IpcConfirmedPresenceOutputOverrides::default(),
            ))
        }),
    }
}
